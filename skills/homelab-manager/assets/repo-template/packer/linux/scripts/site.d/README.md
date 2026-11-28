# Site hook

Scripts here (`*.sh`, run in name order as root) are this repo's own build steps: they run in every template
build (`packer/linux` and the ISO builds) after the skill's provisioning and before `cleanup.sh`. They belong to
you; the skill never replaces them. Their environment has `HM_BUILD` (linux, debian-iso, rocky-iso), `HM_DISTRO`
(e.g. rocky9) and the `site_env` Packer variable (non-secret settings). Keep secrets out of them.
