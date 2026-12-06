#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# setup.sh - make this mac ready to work on barnacle. Run it once, re-run it
# whenever dev/Dockerfile changes.
#
# Three things, in order:
#
#   1. dev/sysroot.sh        generates build/vmlinux.h and the skeleton in the
#                            container, then mirrors the container's headers
#                            into dev/ide_sysroot/. CMakeLists.txt finds the
#                            toolchain file there by itself, so this is the
#                            whole of the IDE's code model -- no CLion
#                            toolchain, profile or generation option.
#   2. External Tools        Barnacle > Build / Clean / Check in CLion, each
#                            one of the dev/ scripts, so they run in the
#                            container.
#   3. a build target        "barnacle (container)" in the target dropdown,
#                            which makes Cmd-F9 a container build.
#
# Idempotent: every step overwrites what it wrote last time.
#
# CLion reads both config files at startup and rewrites the tools file when it
# exits, so quit CLion first or re-run this afterwards.
#
# Usage: dev/setup.sh

set -euo pipefail

. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

SUPPORT=$HOME/Library/Application\ Support/JetBrains

case "${1:-}" in
-h | --help)
    sed -n '3,27p' "$0" | sed -e 's/^# //' -e 's/^#$//'
    exit 0
    ;;
esac

"$DEV_ROOT/dev/sysroot.sh"

# [AISLOP]: A cache remembers which compiler configured it, and cmake will not
# switch toolchains in an existing one -- CLion's cmake-build-debug/ was
# configured with Apple's cc for Darwin, so a reload against the mirror fails
# on the mismatch rather than reconfiguring. Dropping the cache file is enough
# to make the next reload a fresh configure; the directories themselves, and
# anything already built in them, are left alone.
dev_say "clearing stale cmake caches"
for d in "$DEV_ROOT"/cmake-build-* "$DEV_ROOT"/build-cmake; do
    if [ -f "$d/CMakeCache.txt" ]; then
        rm -f "$d/CMakeCache.txt"
        rm -rf "$d/CMakeFiles"
        printf 'cleared %s\n' "${d#"$DEV_ROOT"/}"
    fi
done

dev_say "installing CLion external tools"

if pgrep -f 'CLion.app/Contents/MacOS/clion' >/dev/null 2>&1; then
    printf 'CLion is running; it will overwrite the tools file when it exits.\n'
    printf 'Quit CLion and run this again.\n'
fi

# Compiler paths come out of make relative to the repo root, and every tool
# runs with the working directory set there, so errors in the console are
# clickable with no path mapping.
found=0
for cfg in "$SUPPORT"/CLion*; do
    [ -d "$cfg" ] || continue
    found=1
    mkdir -p "$cfg/tools"
    cat >"$cfg/tools/Barnacle.xml" <<'XML'
<toolSet name="Barnacle">
  <tool name="Build" description="make all, in the container" showInMainMenu="true" showInEditor="false" showInProject="true" showInSearchPopup="true" disabled="false" useConsole="true" showConsoleOnStdOut="false" showConsoleOnStdErr="true" synchronizeAfterRun="true">
    <exec>
      <option name="COMMAND" value="$ProjectFileDir$/dev/build.sh" />
      <option name="PARAMETERS" value="-j8" />
      <option name="WORKING_DIRECTORY" value="$ProjectFileDir$" />
    </exec>
  </tool>
  <tool name="Clean" description="make clean, in the container" showInMainMenu="true" showInEditor="false" showInProject="true" showInSearchPopup="true" disabled="false" useConsole="true" showConsoleOnStdOut="false" showConsoleOnStdErr="true" synchronizeAfterRun="true">
    <exec>
      <option name="COMMAND" value="$ProjectFileDir$/dev/build.sh" />
      <option name="PARAMETERS" value="clean" />
      <option name="WORKING_DIRECTORY" value="$ProjectFileDir$" />
    </exec>
  </tool>
  <tool name="Check" description="make check, in the container" showInMainMenu="true" showInEditor="false" showInProject="true" showInSearchPopup="true" disabled="false" useConsole="true" showConsoleOnStdOut="true" showConsoleOnStdErr="true" synchronizeAfterRun="true">
    <exec>
      <option name="COMMAND" value="$ProjectFileDir$/dev/test.sh" />
      <option name="PARAMETERS" value="" />
      <option name="WORKING_DIRECTORY" value="$ProjectFileDir$" />
    </exec>
  </tool>
</toolSet>
XML
    printf 'installed %s/tools/Barnacle.xml\n' "$cfg"
done

if [ "$found" = 0 ]; then
    printf 'no CLion config under %s\n' "$SUPPORT" >&2
    exit 1
fi

# The ids are fixed rather than generated: CLion keys the selected target in
# workspace.xml by id, so a fresh one each run would deselect the target every
# time this is re-run.
mkdir -p "$DEV_ROOT/.idea"
cat >"$DEV_ROOT/.idea/customTargets.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<project version="4">
  <component name="CLionExternalBuildManager">
    <target id="D0D46455-CA74-4108-B5A6-6DBD2C279D80" name="barnacle (container)" defaultType="TOOL">
      <configuration id="B93F1AAB-D891-4D5C-8E1A-264EB0879006" name="barnacle (container)">
        <build type="TOOL">
          <tool actionId="Tool_Barnacle_Build" />
        </build>
        <clean type="TOOL">
          <tool actionId="Tool_Barnacle_Clean" />
        </clean>
      </configuration>
    </target>
  </component>
</project>
XML
printf 'installed %s/.idea/customTargets.xml\n' "$DEV_ROOT"

dev_say "done"
cat <<'EOF'
Restart CLion, then:

  File > Reload CMake Project      picks up dev/ide_sysroot/toolchain.cmake
  Cmd-F9                           builds in the container
  Tools > External Tools > Barnacle > Check    runs the unit tests there

From a shell: dev/build.sh, dev/test.sh, dev/shell.sh.
EOF
