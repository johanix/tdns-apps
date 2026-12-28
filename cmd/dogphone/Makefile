# dogPhone, dog as an iPhone app. "make" builds the Go half: a static library
# and its header, in a directory for each platform, ios/lib/<Xcode's platform
# name>. Xcode builds the app from ios/dogPhone.xcodeproj. Needs a Mac with
# Xcode, the iOS SDKs and cmake.

GO := go

# The oldest iOS the app runs on; the same as in the Xcode project.
IOS_MIN := 17.0
LIB := ios/lib

# liboqs is built by the script of the dnssec-algorithms version in go.mod, once
# for each version and platform. "host" is for the tests.
PLATFORM := host
ALGS := github.com/johanix/dnssec-algorithms
OQS := $(CURDIR)/$(LIB)/liboqs/$(shell $(GO) list -m -f '{{.Version}}' $(ALGS))/$(PLATFORM)
# Go's build cache looks at CGO_CFLAGS, and not at what a .pc file says.
OQS_ENV := PKG_CONFIG_PATH="$(OQS)/lib/pkgconfig" CGO_CFLAGS="-O2 -g -I$(OQS)/include"

.PHONY: lib slice test vet

lib:
	$(MAKE) slice PLATFORM=iphoneos TRIPLE=arm64-apple-ios$(IOS_MIN)
	$(MAKE) slice PLATFORM=iphonesimulator TRIPLE=arm64-apple-ios$(IOS_MIN)-simulator

$(OQS)/lib/pkgconfig/liboqs-go.pc:
	$(GO) mod download $(ALGS)
	IOS_MIN=$(IOS_MIN) sh "$$($(GO) list -m -f '{{.Dir}}' $(ALGS))/liboqs/build-liboqs-static.sh" $(OQS) $(PLATFORM)

# A Go library does not contain the C libraries it needs, so liboqs is added.
slice: $(OQS)/lib/pkgconfig/liboqs-go.pc
	mkdir -p $(LIB)/$(PLATFORM)
	$(OQS_ENV) CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
	CC="$$(xcrun --sdk $(PLATFORM) -f clang) -isysroot $$(xcrun --sdk $(PLATFORM) --show-sdk-path) -target $(TRIPLE)" \
	   $(GO) build -trimpath -ldflags='-s -w' -buildmode=c-archive -o $(LIB)/$(PLATFORM)/libdogphone.a .
	xcrun libtool -static -o $(LIB)/$(PLATFORM)/both.a $(LIB)/$(PLATFORM)/libdogphone.a $(OQS)/lib/liboqs.a
	mv $(LIB)/$(PLATFORM)/both.a $(LIB)/$(PLATFORM)/libdogphone.a
	cp module.modulemap $(LIB)/$(PLATFORM)/

test vet: $(OQS)/lib/pkgconfig/liboqs-go.pc
	$(OQS_ENV) $(GO) $@ ./...
