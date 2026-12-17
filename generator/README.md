# Generator for steamlang and protobuf

We generate Go code from SteamKit protocol descriptors, namely `steamlang` files and protocol buffer files.

## Dependencies

1. Update to the latest release (recommended if you want stable versions)
If you specifically want the latest published releases/tags rather than potentially unstable development commits:
```
git -C generator/SteamKit fetch --tags
git -C generator/Protobufs fetch --tags
```


Then inspect available tags:
```
git -C generator/SteamKit tag --sort=-version:refname
git -C generator/Protobufs tag --sort=-version:refname
```

Checkout the desired release tags:
```
git -C generator/SteamKit checkout <SteamKit-release-tag>
git -C generator/Protobufs checkout <Protobufs-release-tag>
```

Get SteamKit submodule: `git submodule update --init --recursive`.

Finally:
```
git add generator/SteamKit generator/Protobufs
git commit -m "Update submodules to latest releases"
```


Important distinction: git submodule update --remote does not select the latest GitHub release. It selects the latest commit on the configured tracking branch.
GitHub+1


For your two dependencies, I'd use option 2 if you want reproducible builds.

You can verify the updated references with:
git submodule status
git diff --submodule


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
