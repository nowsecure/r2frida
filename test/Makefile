all: new

new:
	r2r -u db/extras

release:
	sh release.sh

# old testsuite used in travis not used nowadays, needs care
old:
	mkdir -p suite/node_modules
	cd suite && npm i
	cd suite && npm run build
	cd suite && node index.js

.PHONY: all new old release

# EOF takes the fast exit path in r2. An explicit close before EOF must not clean up twice.
check-exit:
	@set -e; for cmd in '' 'o-*'; do \
		output=$$(R2_LOG_LEVEL=6 r2 -e scr.color=0 -e scr.prompt=false -c "$$cmd" frida://0 </dev/null 2>&1); \
		printf '%s\n' "$$output" | awk '/perform_request .*prepare-close/ { sent++; pending=1 } /request performed/ && pending { ack++; pending=0 } END { exit !(sent == 1 && ack == 1) }' || { printf '%s\n' "$$output"; exit 1; }; \
	done

.PHONY: check-exit
