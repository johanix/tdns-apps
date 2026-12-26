# dogPhone, dog as an iPhone app. "make" builds the Go half: a static library
# and its header, in a directory for each platform, ios/lib/<Xcode's platform
# name>. Xcode builds the app from ios/dogPhone.xcodeproj. Needs a Mac with
# Xcode and the iOS SDKs.

GO := go

# The oldest iOS the app runs on; the same as in the Xcode project.
IOS_MIN := 17.0
LIB := ios/lib

.PHONY: lib slice test

lib:
	$(MAKE) slice PLATFORM=iphoneos TRIPLE=arm64-apple-ios$(IOS_MIN)
	$(MAKE) slice PLATFORM=iphonesimulator TRIPLE=arm64-apple-ios$(IOS_MIN)-simulator

slice:
	mkdir -p $(LIB)/$(PLATFORM)
	CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
	CC="$$(xcrun --sdk $(PLATFORM) -f clang) -isysroot $$(xcrun --sdk $(PLATFORM) --show-sdk-path) -target $(TRIPLE)" \
	   $(GO) build -trimpath -ldflags='-s -w' -buildmode=c-archive -o $(LIB)/$(PLATFORM)/libdogphone.a .
	cp module.modulemap $(LIB)/$(PLATFORM)/

test:
	$(GO) test ./...
