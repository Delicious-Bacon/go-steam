# Generator for steamlang and protobuf

We generate Go code from SteamKit protocol descriptors, namely `steamlang` files and protocol buffer files.

## Dependencies
1. Get SteamKit submodule: `git submodule update --init --recursive`.
2. Install [`protoc`](https://developers.google.com/protocol-buffers/docs/downloads), the protocol buffer compiler.

    ```
    ✗ protoc --version
    libprotoc 3.15.8
    ```

3. Install `protoc-gen-go`: `go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.27.1`.

    ```
    ✗ protoc-gen-go --version
    protoc-gen-go v1.27.1
    ```

4. Install the .NET Core SDK (3.1 or later). I used 9.0.104.

## Execute generator

INSIDE THE generator FOLDER:

Execute `go run generator.go clean proto steamlang` OR
```
env -u CustomAfterMicrosoftCommonTargets \
    -u CustomAfterMicrosoftCommonCrossTargetingTargets \
    -u EnableProjectDataOnBuild \
    go run generator.go clean proto steamlang
```
if the dotnet tools fail due to VSCode integration.

This clean builds the files, then builds protocol buffer files and then builds steamlang files.
