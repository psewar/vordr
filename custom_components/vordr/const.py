"""Constants of the Vördr integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "vordr"
VERSION: Final = "0.73.0"  # keep in step with manifest.json

CONF_URL: Final = "url"
CONF_NAME: Final = "name"
CONF_CA_PEM: Final = "ca_pem"
CONF_PRIVATE_KEY: Final = "private_key"

DEFAULT_NAME: Final = "homeassistant"

# Events for automations (design/ha-integration.md, section 6).
EVENT_PROBLEM: Final = "vordr_problem"
EVENT_RUN_FINISHED: Final = "vordr_run_finished"
# One of Home Assistant's own updates installed by Vördr ended (ADR-0164), with a fixed result code.
EVENT_HA_UPDATE_FINISHED: Final = "vordr_ha_update_finished"
# The optional AI explanation of a failed run (ADR-0166), advisory only, with a fixed code.
EVENT_AI_EXPLANATION: Final = "vordr_ai_explanation"

# Problem reasons besides the result codes, as internal/hub/view.go defines them.
REASONS: Final = (
    "offline",
    "stale",
    "check_failed",
    "reboot_pending",
    "no_report",
    "malicious_package",  # an installed pip/npm package is malware according to OSV
    "vulnerable_package",  # an installed pip/npm package has a known vulnerability
    "view_too_large",  # what the host reports is more than the hub passes on (ADR-0278)
    "software_not_running",  # a container or service is down, and agent.yaml calls that a problem (ADR-0288)
)
REASON_REBOOT_PENDING: Final = "reboot_pending"  # a reboot needed for longer than the hub's limit (ADR-0014)

# What the update entity "Container images" and the sensor "Outdated images" show of one outdated image (ADR-0113).
IMAGE_UPDATE_KEYS: Final = (
    "image",
    "tag",
    "containers",
    "rebuilt",
    "rebuilt_at",
    "rebuilt_ready",
    "latest",
    "candidate",
    "latest_at",
    "major",
    "same_major",  # the smaller step beside a new major version (ADR-0131)
    "services",
)

# Phases while a job runs and result codes once it is done, as internal/protocol/codes.go defines them. The
# last-run sensor is an enum of exactly these.
# backing_up: an install waits for the fresh backup of its guest (ADR-0096).
PHASES: Final = ("queued", "prechecking", "downloading", "installing", "verifying", "rebooting", "backing_up")
CODES: Final = (
    "ok",
    "ok_reboot_required",
    "rejected_invalid_job",
    "rejected_scope_not_allowed",
    "rejected_outside_window",
    "rejected_rate_limited",
    "rejected_busy",
    "rejected_not_allowed",
    "rejected_unsupported",
    "rejected_not_idle",  # the host's idle check says it is busy; nothing was rebooted (ADR-0155)
    "rejected_in_use",  # removal: something on the host needs the package; nothing was removed (ADR-0228, ADR-0236)
    "rejected_changed",  # removal: gone, or no longer certain that only this package goes (ADR-0228, ADR-0236)
    "rejected_last_reboot_failed",  # the last reboot did not take; none until the host booted otherwise (ADR-0153)
    "precheck_disk_space",
    "precheck_package_db_broken",
    "precheck_repo_unreachable",
    "precheck_hash_mismatch",  # the downloaded installer does not match its source's hash; nothing installed (ADR-0151)
    "precheck_would_remove_packages",
    "precheck_version_flagged",
    "precheck_version_too_new",
    "precheck_decision_needed",  # new vulnerabilities, none worse than installed: a person decides (ADR-0292)
    "precheck_vetting_unavailable",
    "precheck_not_from_registry",
    "precheck_writable_by_others",  # another account can change what a pip/npm update would start (ADR-0282)
    "failed_package_manager",
    "failed_verification",
    "failed_health",
    "failed_windows_update",
    "failed_target_auth",  # proxy instance: the appliance refused the service account
    "failed_target_tls",  # proxy instance: the appliance's certificate does not match
    "failed_target_hostkey",  # proxy instance over SSH: the appliance does not offer the pinned host key
    "failed_config_backup",  # proxy instance: the configuration backup failed
    "device_format_unknown",  # proxy instance on its device: a file of the device has an unknown form (ADR-0271)
    "device_check_stale",  # proxy instance on its device: the device's own update check has stopped (ADR-0271)
    "raid_degraded",  # proxy instance on its device: a data array misses a member (ADR-0271)
    "disk_warning",  # proxy instance on its device: the device judges a disk not normal (ADR-0271)
    "failed_backup",  # the backup right before the install did not come about; nothing was installed
    "failed_tool",  # investigate job: the tool failed or wrote nothing readable (ADR-0252)
    "timeout",
    "aborted",
    "interrupted",
)
