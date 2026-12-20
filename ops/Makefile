PY?=python3
CLI=./ops/admin_cli.py

# Set BASE_URL, DOORMAN_ADMIN_EMAIL, DOORMAN_ADMIN_PASSWORD via env or defaults.
#
# Snapshot path: SNAPSHOT_PATH=/app/data/x.bin (preferred). `PATH=...` given on the
# make command line is still honored; the shell's own $PATH is never used.
# Target user: TARGET_USER=alice (preferred). `USER=...` given on the make command
# line is still honored; the login $USER from the environment is never used.

SNAPSHOT_FILE := $(or $(SNAPSHOT_PATH),$(if $(filter command line,$(origin PATH)),$(PATH),))
TARGET_USERNAME := $(or $(TARGET_USER),$(if $(filter command line,$(origin USER)),$(USER),))

define require_target_user
	@if [ -z "$(TARGET_USERNAME)" ]; then echo "Set TARGET_USER=<username> (or USER=<username> on the make command line)" >&2; exit 2; fi
endef

.PHONY: metrics dump restore chaos-on chaos-off chaos-stats revoke enable-user disable-user rotate-admin

metrics:
	$(PY) $(CLI) --yes metrics

dump:
	$(PY) $(CLI) --yes dump $(if $(SNAPSHOT_FILE),--path '$(SNAPSHOT_FILE)',)

restore:
	$(PY) $(CLI) --yes restore $(if $(SNAPSHOT_FILE),--path '$(SNAPSHOT_FILE)',)

chaos-on:
	$(PY) $(CLI) --yes chaos redis --enabled --duration-ms $(or $(DURATION),15000)

chaos-off:
	$(PY) $(CLI) --yes chaos redis --duration-ms 0

chaos-stats:
	$(PY) $(CLI) chaos-stats

revoke:
	$(require_target_user)
	$(PY) $(CLI) --yes revoke '$(TARGET_USERNAME)'

enable-user:
	$(require_target_user)
	$(PY) $(CLI) --yes enable-user '$(TARGET_USERNAME)'

disable-user:
	$(require_target_user)
	$(PY) $(CLI) --yes disable-user '$(TARGET_USERNAME)'

rotate-admin:
	$(PY) $(CLI) --yes rotate-admin $(if $(PASSWORD),--password '$(PASSWORD)',)
