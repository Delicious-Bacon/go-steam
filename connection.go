package steam

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Philipp15b/go-steam/v3/cryptoutil"
	"github.com/Philipp15b/go-steam/v3/protocol"
	"github.com/gorilla/websocket"
	"golang.org/x/net/proxy"
)

type connection interface {
	SetReadDeadline(time.Time) error
	Read() (*protocol.Packet, error)
	Write([]byte) error
	Close() error
	SetEncryptionKey([]byte)
	IsEncrypted() bool
}

const tcpConnectionMagic uint32 = 0x31305456 // "VT01"

type tcpConnection struct {
	conn        net.Conn
	ciph        cipher.Block
	cipherMutex sync.RWMutex
}

func (c *tcpConnection) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// dialTCP with an optional proxy dialer
func dialTCP(ctx context.Context, maybeProxyDialer proxy.ContextDialer, addr *net.TCPAddr) (*tcpConnection, error) {

	var (
		conn net.Conn
		err  error
	)

	if maybeProxyDialer != nil {
		conn, err = maybeProxyDialer.DialContext(ctx, "tcp", addr.String())
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
	}
	if err != nil {
		return nil, err
	}

	return &tcpConnection{conn: conn}, nil
}

func (c *tcpConnection) Read() (*protocol.Packet, error) {
	// All packets begin with a packet length
	var packetLen uint32
	err := binary.Read(c.conn, binary.LittleEndian, &packetLen)
	if err != nil {
		return nil, err
	}

	// A magic value follows for validation
	var packetMagic uint32
	err = binary.Read(c.conn, binary.LittleEndian, &packetMagic)
	if err != nil {
		return nil, err
	}
	if packetMagic != tcpConnectionMagic {
		return nil, fmt.Errorf("Invalid connection magic! Expected %d, got %d!", tcpConnectionMagic, packetMagic)
	}

	buf := make([]byte, packetLen)
	_, err = io.ReadFull(c.conn, buf)
	if err == io.ErrUnexpectedEOF {
		return nil, io.EOF
	}
	if err != nil {
		return nil, err
	}

	// Packets after ChannelEncryptResult are encrypted
	c.cipherMutex.RLock()
	defer c.cipherMutex.RUnlock()
	if c.ciph != nil {
		buf, err = cryptoutil.SymmetricDecrypt(c.ciph, buf)
		if err != nil {
			return nil, err
		}
	}

	return protocol.NewPacket(buf)
}

// Writes a message. This may only be used by one goroutine at a time.
func (c *tcpConnection) Write(message []byte) error {
	c.cipherMutex.RLock()
	if c.ciph != nil {
		message = cryptoutil.SymmetricEncrypt(c.ciph, message)
	}
	c.cipherMutex.RUnlock()

	err := binary.Write(c.conn, binary.LittleEndian, uint32(len(message)))
	if err != nil {
		return err
	}
	err = binary.Write(c.conn, binary.LittleEndian, tcpConnectionMagic)
	if err != nil {
		return err
	}

	_, err = c.conn.Write(message)
	return err
}

func (c *tcpConnection) Close() error {
	return c.conn.Close()
}

func (c *tcpConnection) SetEncryptionKey(key []byte) {
	c.cipherMutex.Lock()
	defer c.cipherMutex.Unlock()
	if key == nil {
		c.ciph = nil
		return
	}
	if len(key) != 32 {
		panic("Connection AES key is not 32 bytes long!")
	}

	var err error
	c.ciph, err = aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
}

func (c *tcpConnection) IsEncrypted() bool {
	c.cipherMutex.RLock()
	defer c.cipherMutex.RUnlock()
	return c.ciph != nil
}

// wsConnection implements a Steam CM connection over WebSocket.
// TLS provides transport encryption, so Steam channel encryption is unnecessary.
type wsConnection struct {
	conn *websocket.Conn
}

func dialWebSocket(
	ctx context.Context,
	maybeProxyDialer proxy.ContextDialer,
	addr string,
) (*wsConnection, error) {
	endpoint := "wss://" + addr + "/cmsocket/"

	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
	}

	if maybeProxyDialer != nil {
		dialer.NetDialContext = maybeProxyDialer.DialContext
	}

	conn, resp, err := dialer.DialContext(ctx, endpoint, nil)
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf(
				"websocket handshake failed (HTTP %d): %w",
				resp.StatusCode,
				err,
			)
		}
		return nil, fmt.Errorf("websocket connection failed: %w", err)
	}

	return &wsConnection{conn: conn}, nil
}

func (c *wsConnection) SetReadDeadline(t time.Time) error {
	// Gorilla WebSocket connections cannot safely recover from read timeouts.
	// Closing the connection interrupts ReadMessage when the client disconnects.
	return nil
}

func (c *wsConnection) Read() (*protocol.Packet, error) {
	messageType, data, err := c.conn.ReadMessage()
	if err != nil {
		return nil, err
	}

	if messageType != websocket.BinaryMessage {
		return nil, fmt.Errorf("unexpected WebSocket message type: %d", messageType)
	}

	return protocol.NewPacket(data)
}

func (c *wsConnection) Write(message []byte) error {
	return c.conn.WriteMessage(websocket.BinaryMessage, message)
}

func (c *wsConnection) Close() error {
	return c.conn.Close()
}

func (c *wsConnection) SetEncryptionKey(key []byte) {
	// TLS replaces Steam channel encryption.
}

func (c *wsConnection) IsEncrypted() bool {
	return false
}
