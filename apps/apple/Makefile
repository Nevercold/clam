# Uploads the app to TestFlight, for iPhone and iPad or with PLATFORM=macOS for the
# Mac. Run build-core.sh first.
#
# AppStoreConnect.local.mk is not in the repository. It sets ASC_KEY_ID,
# ASC_ISSUER_ID and ASC_KEY_PATH of an App Store Connect API key. Signing uses the
# team that is signed in to Xcode.
ASC_CONFIG ?= AppStoreConnect.local.mk
-include $(ASC_CONFIG)
export ASC_KEY_ID ASC_ISSUER_ID ASC_KEY_PATH FEEDBACK_EMAIL

# With EXTERNAL=1 the build also goes to the beta review and to external testers.
override EXTERNAL := $(if $(filter command line,$(origin EXTERNAL)),$(EXTERNAL),0)
export EXTERNAL

PLATFORM ?= iOS
NOTES := TestFlight/notes$(if $(filter macOS,$(PLATFORM)),-macOS).md
export PLATFORM

OUTPUT := ../../target/testflight-$(PLATFORM)
# Every upload needs a higher number than the one before.
BUILD_NUMBER := $(shell date -u +%y%m%d%H%M)

.PHONY: upload notes info status acknowledgements

upload:
	rm -rf $(OUTPUT)
	mkdir -p $(OUTPUT)
	date -u +%Y-%m-%dT%H:%M:%SZ > $(OUTPUT)/started
	xcodebuild archive -project Vault.xcodeproj -scheme Vault -configuration Release \
		-destination 'generic/platform=$(PLATFORM)' -archivePath $(OUTPUT)/Clam.xcarchive \
		-derivedDataPath ../../target/xcode-check -allowProvisioningUpdates -quiet \
		CURRENT_PROJECT_VERSION=$(BUILD_NUMBER)
	xcodebuild -exportArchive -archivePath $(OUTPUT)/Clam.xcarchive \
		-exportOptionsPlist ExportOptions.plist -exportPath $(OUTPUT)/export \
		-allowProvisioningUpdates

# Waits until Apple has processed the upload.
notes:
	@SINCE=$$(cat $(OUTPUT)/started) swift scripts/testflight.swift notes $(NOTES)

info:
	@swift scripts/testflight.swift info TestFlight/description.md

# After changes of the dependencies. Needs cargo.
acknowledgements:
	@swift scripts/acknowledgements.swift

status:
	@swift scripts/testflight.swift status
