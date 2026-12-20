package steam

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/proxy"

	"github.com/Philipp15b/go-steam/v3/cryptoutil"
	"github.com/Philipp15b/go-steam/v3/netutil"
	"github.com/Philipp15b/go-steam/v3/protocol"
	"github.com/Philipp15b/go-steam/v3/protocol/protobuf"
	"github.com/Philipp15b/go-steam/v3/protocol/steamlang"
	"github.com/Philipp15b/go-steam/v3/steamid"
)

type ConnState int

const (
	StateDisconnected ConnState = iota
	StateConnecting
	StateConnected
	StateLoggingIn
	StateLoginFailed
	StateLoginBlocked
	StateAwaiting2FA
	StateLoggedIn
)

var (
	stateNames = map[ConnState]string{
		StateDisconnected: "Disconnected",
		StateConnecting:   "Connecting",
		StateConnected:    "Connected",
		StateLoggingIn:    "Logging in",
		StateAwaiting2FA:  "Awaiting 2FA",
		StateLoginFailed:  "Login failed",
		StateLoggedIn:     "Logged in",
	}
)

// String returns a string representation of the connection state.
func (s ConnState) String() string {
	return stateNames[s]
}

// Represents a client to the Steam network.
// Always poll events from the channel returned by Events() or receiving messages will stop.
// All access, unless otherwise noted, should be threadsafe.
//
// When a FatalErrorEvent is emitted, the connection is automatically closed. The same client can be used to reconnect.
// Other errors don't have any effect.
type Client struct {
	// these need to be 64 bit aligned for sync/atomic on 32bit
	sessionId    int32
	_            uint32
	steamId      uint64
	currentJobId uint64

	Auth          *Auth
	Social        *Social
	Web           *Web
	Notifications *Notifications
	Trading       *Trading
	GC            *GameCoordinator

	events        chan interface{}
	handlers      []PacketHandler
	handlersMutex sync.RWMutex

	jobHandlersMutex sync.RWMutex
	jobHandlers      map[protocol.JobId]chan *protocol.Packet
	tempSessionKey   []byte

	mutex     sync.RWMutex // guarding conn and writeChan
	conn      connection
	writeChan chan protocol.IMsg
	writeBuf  *bytes.Buffer

	proxyDialer proxy.ContextDialer

	ctx    context.Context
	cancel context.CancelFunc

	state   ConnState
	stateMu sync.Mutex
}

type PacketHandler interface {
	HandlePacket(*protocol.Packet)
}

func NewClient() *Client {
	client := &Client{
		events:   make(chan interface{}, 3),
		writeBuf: new(bytes.Buffer),
	}

	client.Auth = &Auth{client: client}
	client.RegisterPacketHandler(client.Auth)

	client.Social = newSocial(client)
	client.RegisterPacketHandler(client.Social)

	client.Web = &Web{client: client}
	client.RegisterPacketHandler(client.Web)

	client.Notifications = newNotifications(client)
	client.RegisterPacketHandler(client.Notifications)

	client.Trading = &Trading{client: client}
	client.RegisterPacketHandler(client.Trading)

	client.GC = newGC(client)
	client.RegisterPacketHandler(client.GC)

	client.jobHandlers = map[protocol.JobId]chan *protocol.Packet{}

	return client
}

// setState sets the state of the client in a thread-safe way.
func (c *Client) setState(s ConnState) {
	c.stateMu.Lock()
	c.state = s
	c.stateMu.Unlock()
}

// State returns the current state of the client.
func (c *Client) State() ConnState {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.state
}

// Get the event channel. By convention all events are pointers, except for errors.
// It is never closed.
func (c *Client) Events() <-chan interface{} {
	return c.events
}

func (c *Client) Emit(event interface{}) {
	c.events <- event
}

// Emits a FatalErrorEvent and disconnects.
func (c *Client) Fatalf(err error) {
	c.Emit(FatalErrorEvent(err))
	c.disconnect(false)
}

// Emits an error.
func (c *Client) Errorf(err error) {
	c.Emit(err)
}

// Registers a PacketHandler that receives all incoming packets.
func (c *Client) RegisterPacketHandler(handler PacketHandler) {
	c.handlersMutex.Lock()
	defer c.handlersMutex.Unlock()
	c.handlers = append(c.handlers, handler)
}

func (c *Client) WaitForJobPacket(jobID protocol.JobId) chan *protocol.Packet {
	c.jobHandlersMutex.Lock()
	defer c.jobHandlersMutex.Unlock()
	ch := make(chan *protocol.Packet, 1)
	c.jobHandlers[jobID] = ch
	return ch
}

func (c *Client) GetNextJobId() protocol.JobId {
	return protocol.JobId(atomic.AddUint64(&c.currentJobId, 1))
}

func (c *Client) SteamId() steamid.SteamId {
	return steamid.SteamId(atomic.LoadUint64(&c.steamId))
}

func (c *Client) SessionId() int32 {
	return atomic.LoadInt32(&c.sessionId)
}

// SetProxyDialer to use for Steam connections
// Disconnects the connection if it is currently connected
func (c *Client) SetProxyDialer(dialer proxy.ContextDialer) {
	if c.State() > StateDisconnected {
		c.disconnect(false)
	}

	c.proxyDialer = dialer
}

func (c *Client) startConnection(ctx context.Context, conn connection) {
	ctx, cancel := context.WithCancel(ctx)

	c.mutex.Lock()
	c.conn = conn
	c.writeChan = make(chan protocol.IMsg, 5)
	c.ctx = ctx
	c.cancel = cancel
	c.mutex.Unlock()

	go c.readLoop(ctx)
	go c.writeLoop(ctx)

	c.Emit(ConnectedEventTCP{
		Ctx: ctx,
	})
}

// Connects to a random Steam server and returns its address.
// If this client is already connected, it is disconnected first.
// This method tries to use an address from the Steam Directory and falls
// back to the built-in server list if the Steam Directory can't be reached.
// If you want to connect to a specific server, use `ConnectTo`.
//
// Deprecated: Steam CM connections should use [Client.ConnectWebSocket].
func (c *Client) Connect(ctx context.Context) (*netutil.PortAddr, error) {
	var server *netutil.PortAddr

	// try to initialize the directory cache
	if !steamDirectoryCache.IsInitialized() {
		_ = steamDirectoryCache.Initialize()
	}
	if steamDirectoryCache.IsInitialized() {
		server = steamDirectoryCache.GetRandomCM()
	} else {
		server = GetRandomCM()
	}

	err := c.ConnectTo(ctx, server)
	return server, err
}

// Connects to a specific server.
// You may want to use one of the `GetRandom*CM()` functions in this package.
// If this client is already connected, it is disconnected first.
//
// Deprecated: Steam CM connections should use [Client.ConnectToWebSocket].
func (c *Client) ConnectTo(ctx context.Context, addr *netutil.PortAddr) error {
	return c.ConnectToBind(ctx, addr)
}

// Connects to a specific server, and binds to a specified local IP
// If this client is already connected, it is disconnected first.
//
// Deprecated: Steam CM connections should use [Client.ConnectToWebSocket].
func (c *Client) ConnectToBind(ctx context.Context, addr *netutil.PortAddr) error {
	if c.State() > StateDisconnected {

		c.disconnect(false)
	}

	c.setState(StateConnecting)

	conn, err := dialTCP(ctx, c.proxyDialer, addr.ToTCPAddr())
	if err != nil {
		c.Fatalf(fmt.Errorf("dialTCP during connect failed: %w", err))
		return err
	}

	c.startConnection(ctx, conn)
	return nil
}

// ConnectWebSocket discovers Steam WebSocket CMs and connects to one.
func (c *Client) ConnectWebSocket(ctx context.Context) error {
	var server string

	// try to initialize the directory cache
	if !steamDirectoryCache.IsInitialized() {
		_ = steamDirectoryCache.Initialize()
	}
	if steamDirectoryCache.IsInitialized() {
		server = steamDirectoryCache.GetRandomCMWebsocket()
	} else {
		server = GetRandomCMWebsocket()
	}

	return c.ConnectToWebSocket(ctx, server)
}

// ConnectToWebSocket connects to a specific Steam CM using WebSocket.
// The address must be in host:port format.
func (c *Client) ConnectToWebSocket(ctx context.Context, addr string) error {
	if c.State() > StateDisconnected {
		c.disconnect(false)
	}

	c.setState(StateConnecting)

	conn, err := dialWebSocket(ctx, c.proxyDialer, addr)
	if err != nil {
		c.Fatalf(fmt.Errorf("dialWebSocket during connect failed: %w", err))
		return err
	}

	c.tempSessionKey = nil
	c.startConnection(ctx, conn)

	// TLS already provides a secured channel.
	// No ChannelEncrypt handshake is necessary.
	c.setState(StateConnected)
	c.Emit(&ConnectedEvent{
		Ctx: ctx,
	})

	return nil
}

// Disconnect disconnects the client from the server and
// sets the state to `StateDisconnected`.
func (c *Client) Disconnect() {

	c.disconnect(false)
}

func (c *Client) disconnect(loggingIn bool) {

	c.mutex.Lock()
	defer func() {
		c.mutex.Unlock()
	}()

	if !loggingIn {
		// We're not logging in, so reset state to default.
		c.setState(StateDisconnected)
	}

	if c.conn == nil {
		// Not connected.
		return
	}

	c.conn.Close()
	c.conn = nil

	if c.cancel != nil {
		c.cancel() // kills the read/write loops
	}

	c.Emit(&DisconnectedEvent{
		OnLoginFlow: loggingIn,
	})
}

// Adds a message to the send queue. Modifications to the given message after
// writing are not allowed (possible race conditions).
//
// Writes to this client when not connected are ignored.
func (c *Client) Write(msg protocol.IMsg) {
	if cm, ok := msg.(protocol.IClientMsg); ok {
		cm.SetSessionId(c.SessionId())
		cm.SetSteamId(c.SteamId())
	}

	c.mutex.RLock()
	ch := c.writeChan
	connAlive := c.conn != nil
	c.mutex.RUnlock()

	if !connAlive || ch == nil {
		return
	}

	select {
	case ch <- msg:
		// success
	default:
		// IMPORTANT: avoids blocking forever

		c.Fatalf(fmt.Errorf("could not write to the send queue, dropping message: %v", msg.GetMsgType()))
	}
}

func (c *Client) readLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return

		default:
			c.mutex.RLock()
			conn := c.conn
			c.mutex.RUnlock()

			if conn == nil {
				return
			}

			err := conn.SetReadDeadline(time.Now().Add(30 * time.Second))
			if err != nil {
				c.Fatalf(fmt.Errorf("error setting read deadline: %w", err))
				return
			}

			packet, err := conn.Read()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					// expected → just retry loop
					continue
				}

				c.Fatalf(fmt.Errorf("error reading from the connection: %w", err))
				return
			}

			c.handlePacket(packet)
		}
	}
}

func (c *Client) writeLoop(ctx context.Context) {
	for {
		select {
		case msg, ok := <-c.writeChan:
			if !ok {
				return
			}

			c.mutex.RLock()
			conn := c.conn
			c.mutex.RUnlock()

			if conn == nil {
				return
			}

			err := msg.Serialize(c.writeBuf)
			if err != nil {
				c.writeBuf.Reset()
				c.Fatalf(fmt.Errorf("serialize message error: %w", err))
				return
			}

			err = conn.Write(c.writeBuf.Bytes())
			c.writeBuf.Reset()

			if err != nil {
				c.Fatalf(fmt.Errorf("write error: %w", err))
				return
			}

		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) heartbeatLoop(ctx context.Context, seconds time.Duration) {
	ticker := time.NewTicker(seconds * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			c.Write(protocol.NewClientMsgProtobuf(
				steamlang.EMsg_ClientHeartBeat,
				new(protobuf.CMsgClientHeartBeat),
			))

		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) handlePacket(packet *protocol.Packet) {
	switch packet.EMsg {
	case steamlang.EMsg_ChannelEncryptRequest:
		c.handleChannelEncryptRequest(packet)
	case steamlang.EMsg_ChannelEncryptResult:
		c.handleChannelEncryptResult(packet)
	case steamlang.EMsg_Multi:
		c.handleMulti(packet)
	}

	c.handlersMutex.RLock()
	defer c.handlersMutex.RUnlock()
	for _, handler := range c.handlers {
		handler.HandlePacket(packet)
	}

	c.jobHandlersMutex.RLock()
	defer c.jobHandlersMutex.RUnlock()
	if ch, ok := c.jobHandlers[packet.TargetJobId]; ok {
		ch <- packet
		delete(c.jobHandlers, packet.TargetJobId)
	}
}

func (c *Client) handleChannelEncryptRequest(packet *protocol.Packet) {
	body := steamlang.NewMsgChannelEncryptRequest()
	packet.ReadMsg(body)

	if body.Universe != steamlang.EUniverse_Public {
		c.Fatalf(fmt.Errorf("invalid univserse %v", body.Universe))
	}

	c.tempSessionKey = make([]byte, 32)
	rand.Read(c.tempSessionKey)
	encryptedKey := cryptoutil.RSAEncrypt(GetPublicKey(steamlang.EUniverse_Public), c.tempSessionKey)

	payload := new(bytes.Buffer)
	payload.Write(encryptedKey)
	binary.Write(payload, binary.LittleEndian, crc32.ChecksumIEEE(encryptedKey))
	payload.WriteByte(0)
	payload.WriteByte(0)
	payload.WriteByte(0)
	payload.WriteByte(0)

	c.Write(protocol.NewMsg(steamlang.NewMsgChannelEncryptResponse(), payload.Bytes()))
}

func (c *Client) handleChannelEncryptResult(packet *protocol.Packet) {
	body := steamlang.NewMsgChannelEncryptResult()
	packet.ReadMsg(body)

	if body.Result != steamlang.EResult_OK {
		c.Fatalf(fmt.Errorf("encryption failed: %v", body.Result))
		return
	}
	c.conn.SetEncryptionKey(c.tempSessionKey)
	c.tempSessionKey = nil

	c.setState(StateConnected)
	c.Emit(&ConnectedEvent{})
}

func (c *Client) handleMulti(packet *protocol.Packet) {
	body := new(protobuf.CMsgMulti)
	packet.ReadProtoMsg(body)

	payload := body.GetMessageBody()

	if body.GetSizeUnzipped() > 0 {
		r, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			c.Errorf(fmt.Errorf("handleMulti: error while decompressing: %w", err))
			return
		}

		payload, err = io.ReadAll(r)
		if err != nil {
			c.Errorf(fmt.Errorf("handleMulti: error while decompressing: %w", err))
			return
		}
	}

	pr := bytes.NewReader(payload)
	for pr.Len() > 0 {
		var length uint32
		binary.Read(pr, binary.LittleEndian, &length)
		packetData := make([]byte, length)
		pr.Read(packetData)
		p, err := protocol.NewPacket(packetData)
		if err != nil {
			c.Errorf(fmt.Errorf("error reading packet in Multi msg %v: %w", packet, err))
			continue
		}
		c.handlePacket(p)
	}
}
