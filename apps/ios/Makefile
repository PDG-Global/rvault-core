# SPDX-License-Identifier: AGPL-3.0-or-later
.PHONY: xcframework generate build test open
xcframework:
	cd ../.. && bash deploy/ffi/build-apple.sh
	rsync -a --delete ../../deploy/ffi/RvaultFFI.xcframework/ ../RvaultFFI.xcframework/
generate: xcframework
	xcodegen generate
test:
	cd ../RvaultKit && swift test
	xcodegen generate && xcodebuild build -project RvaultIOS.xcodeproj -scheme RvaultApp -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO | tail -5
build: generate
	xcodebuild build -project RvaultIOS.xcodeproj -scheme RvaultApp -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO
open: generate
	open RvaultIOS.xcodeproj
