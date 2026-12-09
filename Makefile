PS5_HOST ?= ps5
PS5_PORT ?= 9021
REPO_BASE_URL ?= https://raw.githubusercontent.com/m97khaled/gta6-rewind/main
REPO_AUTHOR ?= m97khaled
REPO_SOURCE_URL ?= https://github.com/m97khaled/gta6-rewind

ifdef PS5_PAYLOAD_SDK
    include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
    $(error PS5_PAYLOAD_SDK is undefined)
endif

ELF     := gta6-rewind.elf
VERSION := 3.3.2

CFLAGS  := -Wall -Wextra -Werror -Wno-overlength-strings -O2 -g
LDFLAGS :=
LDLIBS  := -lpthread

SRCS := src/main.c
HDRS := src/webui.h

RELEASE_NOTES := \#\# v3.3.2\n- Consolidated Payload Manager metadata (payloads.json, icons.json, icon.svg, README.md) into repo root.\n- Fixed Autosaves search with exact \#number matching, multi-term AND queries, and clean date/time tokens.\n- Added explicit 128x128 SVG dimensions for crisp Payload Manager icon rendering.\n- Includes streaming ZIP export/import, readable timestamped filenames, and pause/resume PS5 alerts.

.PHONY: all clean deploy pldmgr-repo

all: $(ELF) pldmgr-repo

$(ELF): $(SRCS) $(HDRS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS) $(LDLIBS)

pldmgr-repo: $(ELF) icon.svg
	@B64=$$(base64 -w 0 icon.svg); \
	printf '{"icons":{"gta6-rewind":"data:image/svg+xml;base64,%s"}}\n' "$$B64" > icons.json
	@SHA=$$(sha256sum $(ELF) | awk '{print $$1}'); \
	SIZE=$$(stat -c %s $(ELF)); \
	printf '{\n  "name": "GTA VI Rewind",\n  "icons_url": "$(REPO_BASE_URL)/icons.json",\n  "payloads": [\n    {\n      "id": "gta6-rewind",\n      "name": "GTA VI Rewind",\n      "filename": "gta6-rewind.elf",\n      "url": "$(REPO_BASE_URL)/gta6-rewind.elf",\n      "version": "$(VERSION)",\n      "category": "Game Mods",\n      "description": "Live mid-session RAM & manual save rewind tool for GTA VI (PPSA38500).",\n      "author": "$(REPO_AUTHOR)",\n      "icon_key": "gta6-rewind",\n      "source": "$(REPO_SOURCE_URL)",\n      "details_url": "$(REPO_BASE_URL)/README.md",\n      "release_notes": "%s",\n      "sha256": "%s",\n      "size": %s\n    }\n  ]\n}\n' '$(RELEASE_NOTES)' "$$SHA" "$$SIZE" > payloads.json; \
	echo "Generated root payloads.json & icons.json (sha256=$$SHA)"

clean:
	rm -f $(ELF) icons.json payloads.json

deploy: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
