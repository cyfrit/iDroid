// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/blacktop/go-plist"
	"golang.org/x/sys/unix"
)

func writeTestApp(t *testing.T, dir, bundleID, version string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(dir, "Info.plist"), map[string]any{
		"CFBundleIdentifier": bundleID,
		"CFBundleVersion":    version,
	}); err != nil {
		t.Fatal(err)
	}
}

func TestStageSystemApps(t *testing.T) {
	root := t.TempDir()
	staged := filepath.Join(root, "private/var/staged_system_apps")
	bundles := filepath.Join(root, "private/var/containers/Bundle/Application")
	placeholders := filepath.Join(root, "System/Library/AppPlaceholders")

	writeTestApp(t, filepath.Join(staged, "Calculator.app"), "com.apple.calculator", "1")
	writeTestApp(t, filepath.Join(staged, "EmojiPoster.app"), "com.apple.EmojiPoster", "1")
	if err := os.WriteFile(filepath.Join(staged, ".DS_Store"), []byte("ignore"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Pre-existing built-in app without a placeholder must remain in /Applications;
	// pruned poster proxy apps in /Applications must move to .pruned;
	// placeholder-backed apps previously staged into /Applications by an older fwprep
	// must migrate into bundle containers and clear stale LaunchServices caches.
	writeTestApp(t, filepath.Join(root, "Applications/Preferences.app"), "com.apple.Preferences", "1")
	writeTestApp(t, filepath.Join(root, "Applications/PridePosterApp.app"), "com.apple.PridePoster", "1")
	writeTestApp(t, filepath.Join(root, "Applications/Home.app"), "com.apple.Home", "1")
	if err := os.MkdirAll(filepath.Join(placeholders, "Home.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(placeholders, "PridePosterApp.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	lsCache := filepath.Join(root, "private/var/mobile/Containers/Data/InternalDaemon/UUID/Library/Caches/com.apple.LaunchServices-1-v2.csstore")
	if err := os.MkdirAll(filepath.Dir(lsCache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsCache, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := stageSystemApps(root); err != nil {
		t.Fatalf("stageSystemApps: %v", err)
	}

	// Both Calculator.app (from staged_system_apps) and Home.app (migrated from /Applications)
	// must now live in bundle containers with valid containermanagerd metadata.
	got := existingBundleContainers(bundles)
	for _, tc := range []struct {
		id, app string
	}{
		{"com.apple.calculator", "Calculator.app"},
		{"com.apple.Home", "Home.app"},
	} {
		dir, ok := got[tc.id]
		if !ok {
			t.Fatalf("missing bundle container for %s (got %v)", tc.id, got)
		}
		if _, err := os.Stat(filepath.Join(dir, tc.app, "Info.plist")); err != nil {
			t.Fatalf("%s missing in bundle container %s: %v", tc.app, dir, err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, mcmMetadataFile))
		if err != nil {
			t.Fatalf("read metadata for %s: %v", tc.id, err)
		}
		var meta map[string]any
		if _, err := plist.Unmarshal(raw, &meta); err != nil {
			t.Fatalf("unmarshal metadata for %s: %v", tc.id, err)
		}
		if meta["MCMMetadataUUID"] != filepath.Base(dir) {
			t.Fatalf("%s MCMMetadataUUID = %v, want %s", tc.id, meta["MCMMetadataUUID"], filepath.Base(dir))
		}
		if meta["MCMMetadataContentClass"] != uint64(1) && meta["MCMMetadataContentClass"] != int64(1) {
			t.Fatalf("%s MCMMetadataContentClass = %#v, want 1", tc.id, meta["MCMMetadataContentClass"])
		}
	}
	if _, err := os.Stat(filepath.Join(staged, "Calculator.app")); !os.IsNotExist(err) {
		t.Fatalf("staged Calculator.app still exists: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "Applications/Home.app")); !os.IsNotExist(err) {
		t.Fatalf("migrated Home.app still in /Applications: %v", err)
	}
	if _, err := os.Stat(lsCache); !os.IsNotExist(err) {
		t.Fatalf("stale LaunchServices cache should have been cleared on migration: %v", err)
	}
	for _, poster := range []string{"EmojiPoster.app", "PridePosterApp.app"} {
		if _, err := os.Stat(filepath.Join(root, "Applications", poster)); !os.IsNotExist(err) {
			t.Fatalf("poster proxy %s should not be in /Applications", poster)
		}
		if _, err := os.Stat(filepath.Join(staged, ".pruned", poster)); err != nil {
			t.Fatalf("poster proxy %s missing from .pruned: %v", poster, err)
		}
	}
	if _, err := os.Stat(filepath.Join(staged, ".DS_Store")); err != nil {
		t.Fatalf("non-.app file should be left alone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "Applications/Preferences.app")); err != nil {
		t.Fatalf("existing built-in /Applications app missing: %v", err)
	}

	// Second call must be a clean no-op and must not remove fresh LaunchServices caches.
	if err := os.WriteFile(lsCache, []byte("fresh"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("second stageSystemApps: %v", err)
	}
	if _, err := os.Stat(lsCache); err != nil {
		t.Fatalf("fresh LaunchServices cache should not be cleared on no-op run: %v", err)
	}

	// Deleting a bundle container (as installd does on uninstall) must stay deleted across runs.
	homeDir := got["com.apple.Home"]
	if err := os.RemoveAll(homeDir); err != nil {
		t.Fatal(err)
	}
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("post-delete stageSystemApps: %v", err)
	}
	if _, ok := existingBundleContainers(bundles)["com.apple.Home"]; ok {
		t.Fatalf("deleted com.apple.Home reappeared after stageSystemApps")
	}

	// Re-staging over an existing bundle container replaces it in place without duplicating UUIDs
	// and drops any stale SerializedPlaceholder.ipa.
	calcDir := got["com.apple.calculator"]
	stalePlaceholder := filepath.Join(calcDir, "SerializedPlaceholder.ipa")
	if err := os.WriteFile(stalePlaceholder, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeTestApp(t, filepath.Join(staged, "Calculator.app"), "com.apple.calculator", "2")
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("overwrite stageSystemApps: %v", err)
	}
	if got2 := existingBundleContainers(bundles); len(got2) != 1 || got2["com.apple.calculator"] != calcDir {
		t.Fatalf("re-staging duplicated or moved container: got %v, want only %s", got2, calcDir)
	}
	b, err := os.ReadFile(filepath.Join(calcDir, "Calculator.app/Info.plist"))
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if _, err := plist.Unmarshal(b, &info); err != nil || info["CFBundleVersion"] != "2" {
		t.Fatalf("overwritten Info.plist wrong: %v, %v", info, err)
	}
	if _, err := os.Stat(stalePlaceholder); !os.IsNotExist(err) {
		t.Fatalf("stale SerializedPlaceholder.ipa not removed on re-stage: %v", err)
	}
}

func TestMarkMigrated(t *testing.T) {
	root := t.TempDir()
	v := filepath.Join(root, "private/var")
	if err := os.MkdirAll(filepath.Join(v, "mobile/Library/Preferences"), 0o755); err != nil {
		t.Fatal(err)
	}
	sysDir := filepath.Join(root, "System/Library/CoreServices")
	if err := os.MkdirAll(sysDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(sysDir, "SystemVersion.plist"), map[string]any{
		"ProductBuildVersion": "24B156",
		"ProductVersion":      "27.2.1",
	}); err != nil {
		t.Fatal(err)
	}

	if err := markMigrated(root, v); err != nil {
		t.Fatalf("markMigrated: %v", err)
	}
	migPath := filepath.Join(v, "mobile/Library/Preferences/com.apple.migration.plist")
	b, err := os.ReadFile(migPath)
	if err != nil {
		t.Fatalf("read migration plist: %v", err)
	}
	var got map[string]any
	if _, err := plist.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal migration plist: %v", err)
	}
	if got["LastSystemVersion"] != "24B156" {
		t.Fatalf("LastSystemVersion = %v, want 24B156", got["LastSystemVersion"])
	}
	res, ok := got["DMLastMigrationResults"].(map[string]any)
	if !ok || res["buildVersion"] != "24B156" || res["success"] != true {
		t.Fatalf("DMLastMigrationResults = %#v", got["DMLastMigrationResults"])
	}

	// Existing migration plist must be preserved across subsequent runs.
	if err := writePlist(migPath, map[string]any{"LastSystemVersion": "CUSTOM"}); err != nil {
		t.Fatal(err)
	}
	if err := markMigrated(root, v); err != nil {
		t.Fatalf("second markMigrated: %v", err)
	}
	b, _ = os.ReadFile(migPath)
	got = nil
	plist.Unmarshal(b, &got)
	if got["LastSystemVersion"] != "CUSTOM" {
		t.Fatalf("existing migration plist overwritten: %#v", got)
	}
}

func TestPruneLaunchdCache(t *testing.T) {
	// Guard against accidental duplicates or overlap between core keep and disabled sets.
	seen := make(map[string]bool, len(launchdDisabledLabels))
	for _, lbl := range launchdDisabledLabels {
		if seen[lbl] {
			t.Fatalf("duplicate label %q in launchdDisabledLabels", lbl)
		}
		seen[lbl] = true
		if launchdCoreKeepLabels[lbl] {
			t.Fatalf("label %q is in both launchdDisabledLabels and launchdCoreKeepLabels", lbl)
		}
	}

	seenAx := make(map[string]bool, len(launchdDisabledAppExtensions))
	for _, ax := range launchdDisabledAppExtensions {
		if seenAx[ax] {
			t.Fatalf("duplicate appex %q in launchdDisabledAppExtensions", ax)
		}
		seenAx[ax] = true
	}

	root := t.TempDir()
	// Missing launchd.plist is a clean no-op.
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("pruneLaunchdCache (missing): %v", err)
	}

	xpcDir := filepath.Join(root, "System/Library/xpc")
	if err := os.MkdirAll(xpcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origDoc := map[string]any{
		"VersionNumber": uint64(42),
		"AppExtensions": map[string]any{
			"/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex": map[string]any{"_executablePath": "mercury"},
			"/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex":   map[string]any{"_executablePath": "photos"},
		},
		"LaunchDaemons": map[string]any{
			"/System/Library/LaunchDaemons/com.apple.SpringBoard.plist": map[string]any{
				"Label":        "com.apple.SpringBoard",
				"RunAtLoad":    true,
				"KeepAlive":    true,
				"MachServices": map[string]any{"com.apple.springboard.services": true},
			},
			"/System/Library/LaunchDaemons/com.apple.coreduetd.plist": map[string]any{
				"Label":        "com.apple.coreduetd",
				"RunAtLoad":    true,
				"LaunchEvents": map[string]any{"com.apple.notifyd.matching": map[string]any{}},
				"MachServices": map[string]any{"com.apple.coreduetd": true},
			},
			"/System/Library/LaunchDaemons/com.apple.mobile.installd.plist": map[string]any{
				"Label":        "com.apple.mobile.installd",
				"Program":      "/usr/libexec/installd",
				"RunAtLoad":    true,
				"KeepAlive":    map[string]any{"SuccessfulExit": false},
				"LaunchEvents": map[string]any{"com.apple.xpc.activity": map[string]any{}},
				"MachServices": map[string]any{"com.apple.mobile.installd": true},
			},
		},
	}
	cachePath := filepath.Join(xpcDir, "launchd.plist")
	if err := writePlist(cachePath, origDoc); err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}

	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("pruneLaunchdCache: %v", err)
	}
	// Original backup preserved byte-for-byte.
	bakBytes, err := os.ReadFile(cachePath + ".orig")
	if err != nil || string(bakBytes) != string(origBytes) {
		t.Fatalf("launchd.plist.orig mismatch: err=%v", err)
	}

	b, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if _, err := plist.Unmarshal(b, &got); err != nil {
		t.Fatalf("unmarshal pruned: %v", err)
	}
	appex, ok := got["AppExtensions"].(map[string]any)
	if !ok {
		t.Fatalf("top-level AppExtensions lost: %#v", got["AppExtensions"])
	}
	if _, ok := appex["/System/Library/ExtensionKit/Extensions/MercuryPosterExtension.appex"]; !ok {
		t.Fatalf("default MercuryPosterExtension was unexpectedly removed")
	}
	if _, ok := appex["/System/Library/ExtensionKit/Extensions/PhotosPosterProvider.appex"]; !ok {
		t.Fatalf("PhotosPosterProvider was removed from AppExtensions: a chosen poster needs its extension")
	}
	lds := got["LaunchDaemons"].(map[string]any)

	sb := lds["/System/Library/LaunchDaemons/com.apple.SpringBoard.plist"].(map[string]any)
	if sb["RunAtLoad"] != true || sb["KeepAlive"] != true {
		t.Fatalf("core SpringBoard modified: %#v", sb)
	}

	if _, ok := lds["/System/Library/LaunchDaemons/com.apple.coreduetd.plist"]; ok {
		t.Fatalf("coreduetd was not removed from LaunchDaemons")
	}

	inst := lds["/System/Library/LaunchDaemons/com.apple.mobile.installd.plist"].(map[string]any)
	if inst["Disabled"] == true {
		t.Fatalf("installd should stay enabled on-demand, got Disabled=true")
	}
	for _, k := range []string{"RunAtLoad", "KeepAlive", "LaunchEvents"} {
		if _, ok := inst[k]; ok {
			t.Fatalf("installd still has %s", k)
		}
	}
	if _, ok := inst["MachServices"].(map[string]any); !ok {
		t.Fatalf("installd MachServices lost: %#v", inst)
	}
	if inst["Program"] != "/usr/libexec/installd" {
		t.Fatalf("installd Program changed: %#v", inst["Program"])
	}

	// Second call with matching stamp is a clean no-op; removing stamp re-prunes from .orig.
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("second pruneLaunchdCache: %v", err)
	}
	os.Remove(filepath.Join(xpcDir, ".launchd.pruned"))
	if err := pruneLaunchdCache(root); err != nil {
		t.Fatalf("re-prune from .orig: %v", err)
	}
}

func TestJobMigratesStagedSystemApps(t *testing.T) {
	root := t.TempDir()
	writeTestApp(t, filepath.Join(root, "Applications/Home.app"), "com.apple.Home", "1")
	writeTestApp(t, filepath.Join(root, "Applications/Preferences.app"), "com.apple.Preferences", "1")
	if err := os.MkdirAll(filepath.Join(root, "System/Library/AppPlaceholders/Home.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	watchCache := filepath.Join(root, "private/var/containers/Data/System/UUID/Library/Caches/com.apple.LaunchServices-1-v2.csstore")
	if err := os.MkdirAll(filepath.Dir(watchCache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(watchCache, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatalf("jobCmd: %v", err)
	}
	got := existingBundleContainers(filepath.Join(root, "private/var/containers/Bundle/Application"))
	if _, ok := got["com.apple.Home"]; !ok {
		t.Fatalf("jobCmd did not migrate Home.app into bundle container: %v", got)
	}
	if _, err := os.Stat(filepath.Join(root, "Applications/Preferences.app")); err != nil {
		t.Fatalf("built-in Preferences.app should stay in /Applications: %v", err)
	}
	if _, err := os.Stat(watchCache); !os.IsNotExist(err) {
		t.Fatalf("stale watchOS LaunchServices cache was not cleared: %v", err)
	}
}

func TestStageSystemAppsRecovery(t *testing.T) {
	// 1. Interrupted migration: metadata plist exists in a bundle container without the .app
	// yet. Re-running stageSystemApps must move the app into that container instead of deleting it.
	root := t.TempDir()
	bundles := filepath.Join(root, "private/var/containers/Bundle/Application")
	partialDir := filepath.Join(bundles, "11111111-2222-4333-8444-555555555555")
	if err := os.MkdirAll(partialDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(partialDir, mcmMetadataFile), map[string]any{
		"MCMMetadataIdentifier": "com.apple.Home",
		"MCMMetadataUUID":       filepath.Base(partialDir),
	}); err != nil {
		t.Fatal(err)
	}
	writeTestApp(t, filepath.Join(root, "Applications/Home.app"), "com.apple.Home", "1")
	if err := os.MkdirAll(filepath.Join(root, "System/Library/AppPlaceholders/Home.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := stageSystemApps(root); err != nil {
		t.Fatalf("stageSystemApps recovery: %v", err)
	}
	if _, err := os.Stat(filepath.Join(partialDir, "Home.app/Info.plist")); err != nil {
		t.Fatalf("app lost during interrupted-migration recovery: %v", err)
	}

	// 2. Partial migration failure: if one app migrates and a later one fails, stale
	// LaunchServices caches must still be cleared so lsd does not keep stale /Applications paths.
	root2 := t.TempDir()
	writeTestApp(t, filepath.Join(root2, "Applications/AApp.app"), "com.apple.AApp", "1")
	if err := os.MkdirAll(filepath.Join(root2, "Applications/BApp.app"), 0o755); err != nil {
		t.Fatal(err) // intentionally missing Info.plist to trigger error after AApp migrates
	}
	for _, n := range []string{"AApp.app", "BApp.app"} {
		if err := os.MkdirAll(filepath.Join(root2, "System/Library/AppPlaceholders", n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	lsCache := filepath.Join(root2, "private/var/mobile/Containers/Data/InternalDaemon/UUID/Library/Caches/com.apple.LaunchServices-1-v2.csstore")
	if err := os.MkdirAll(filepath.Dir(lsCache), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lsCache, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := stageSystemApps(root2); err == nil {
		t.Fatalf("expected error for malformed BApp.app, got nil")
	}
	if _, err := os.Stat(lsCache); !os.IsNotExist(err) {
		t.Fatalf("stale LaunchServices cache must be cleared after partial migration")
	}
}

func TestClearSetAside(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "kept")
	if err := os.WriteFile(outside, []byte("kept"), 0o644); err != nil {
		t.Fatal(err)
	}
	// No dirs_cleaner yet, as on a Data volume that has not booted.
	clearSetAside(root)
	v := filepath.Join(root, "private/var")
	for _, d := range []string{"dirs_cleaner/4V", "dirs_cleaner/xp/powerlog", "mobile/dirs_cleaner/aB", "tmp/now"} {
		if err := os.MkdirAll(filepath.Join(v, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(v, "dirs_cleaner/xp/powerlog/log"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(v, "dirs_cleaner/4V/link")); err != nil {
		t.Fatal(err)
	}
	clearSetAside(root)
	for _, d := range []string{"dirs_cleaner", "mobile/dirs_cleaner"} {
		left, err := os.ReadDir(filepath.Join(v, d))
		if err != nil || len(left) != 0 {
			t.Errorf("%s: %d left, %v; want it there and empty", d, len(left), err)
		}
	}
	for _, p := range []string{filepath.Join(v, "tmp/now"), outside} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s is gone: %v", p, err)
		}
	}
}

// A dirs_cleaner that is a link names a path of the guest's; nothing behind it is touched.
func TestClearSetAsideLink(t *testing.T) {
	root, other := t.TempDir(), t.TempDir()
	if err := os.MkdirAll(filepath.Join(other, "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "private/var"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(root, "private/var/dirs_cleaner")); err != nil {
		t.Fatal(err)
	}
	clearSetAside(root)
	if _, err := os.Stat(filepath.Join(other, "dir")); err != nil {
		t.Errorf("deleted through the link: %v", err)
	}
}

// One that cannot be deleted keeps neither the others nor the boot.
func TestClearSetAsideUndeletable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes it all the same")
	}
	root := t.TempDir()
	dir := filepath.Join(root, "private/var/dirs_cleaner")
	for _, d := range []string{"aa/kept", "bb/gone"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(filepath.Join(dir, "aa"), 0o555); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(filepath.Join(dir, "aa"), 0o755)
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatalf("fwprep job fails with it: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bb")); !os.IsNotExist(err) {
		t.Errorf("the one after it is still there: %v", err)
	}
}

func readSpringBoardPlist(t *testing.T, path string) (map[string]any, int) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var root any
	format, err := plist.Unmarshal(raw, &root)
	if err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	doc, ok := root.(map[string]any)
	if !ok {
		t.Fatalf("%s: expected dict, got %T", path, root)
	}
	return doc, format
}

func TestSyncSpringBoardIslandFillBinary(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, springBoardManagedRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	initial, err := plist.Marshal(map[string]any{
		"SBDontLockEver":      true,
		"SBDisallowGlassTime": true,
	}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}

	// Off/activities boot with key absent: no-op, bytes and mode preserved.
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("fill=false noop: %v", err)
	}
	afterNoop, err := os.ReadFile(path)
	if err != nil || string(afterNoop) != string(initial) {
		t.Fatalf("fill=false modified plist unexpectedly")
	}

	// Always boot: adds island fill key, keeps fwprep keys, binary format, and 0600 mode.
	if err := syncSpringBoardIslandFill(root, true); err != nil {
		t.Fatalf("fill=true: %v", err)
	}
	doc, format := readSpringBoardPlist(t, path)
	if format != plist.BinaryFormat {
		t.Fatalf("format changed to %d, want BinaryFormat", format)
	}
	if doc["SBDontLockEver"] != true || doc["SBDisallowGlassTime"] != true || doc[islandFillKey] != true {
		t.Fatalf("unexpected keys after fill=true: %#v", doc)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode changed: err=%v mode=%o", err, info.Mode().Perm())
	}

	// Second always boot: idempotent no-op.
	withKey, _ := os.ReadFile(path)
	if err := syncSpringBoardIslandFill(root, true); err != nil {
		t.Fatalf("fill=true idempotent: %v", err)
	}
	if again, _ := os.ReadFile(path); string(again) != string(withKey) {
		t.Fatalf("fill=true rewrote already-set plist")
	}

	// Off/activities after always: removes only island fill key.
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("fill=false remove: %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.BinaryFormat {
		t.Fatalf("format changed on remove to %d", format)
	}
	if doc["SBDontLockEver"] != true || doc["SBDisallowGlassTime"] != true {
		t.Fatalf("fwprep keys lost on remove: %#v", doc)
	}
	if _, ok := doc[islandFillKey]; ok {
		t.Fatalf("%s was not removed: %#v", islandFillKey, doc)
	}
}

func TestSyncSpringBoardIslandFillRecoveryAndXML(t *testing.T) {
	// Missing file (deleted by an earlier build) restores SBDontLockEver for both fill states.
	root := t.TempDir()
	path := filepath.Join(root, springBoardManagedRelPath)
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("missing fill=false: %v", err)
	}
	doc, format := readSpringBoardPlist(t, path)
	if format != plist.BinaryFormat || doc["SBDontLockEver"] != true || len(doc) != 1 {
		t.Fatalf("missing fill=false mismatch: format=%d doc=%#v", format, doc)
	}
	beforeNoop, _ := os.ReadFile(path)
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("second fill=false: %v", err)
	}
	if afterNoop, _ := os.ReadFile(path); string(afterNoop) != string(beforeNoop) {
		t.Fatalf("second fill=false rewrote recovered plist")
	}

	rootFill := t.TempDir()
	pathFill := filepath.Join(rootFill, springBoardManagedRelPath)
	if err := syncSpringBoardIslandFill(rootFill, true); err != nil {
		t.Fatalf("missing fill=true: %v", err)
	}
	doc, format = readSpringBoardPlist(t, pathFill)
	if format != plist.BinaryFormat || doc["SBDontLockEver"] != true || doc[islandFillKey] != true || len(doc) != 2 {
		t.Fatalf("missing fill=true mismatch: format=%d doc=%#v", format, doc)
	}

	// A 1-key XML plist written by an earlier always-mode boot recovers SBDontLockEver for both fill states.
	for _, fill := range []bool{true, false} {
		overwritten, err := plist.Marshal(map[string]any{islandFillKey: true}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, overwritten, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := syncSpringBoardIslandFill(root, fill); err != nil {
			t.Fatalf("1-key recovery fill=%v: %v", fill, err)
		}
		doc, format = readSpringBoardPlist(t, path)
		if format != plist.XMLFormat || doc["SBDontLockEver"] != true {
			t.Fatalf("1-key recovery fill=%v lost SBDontLockEver: format=%d doc=%#v", fill, format, doc)
		}
		if _, ok := doc["SBDisallowGlassTime"]; ok {
			t.Fatalf("1-key recovery fill=%v unexpectedly set SBDisallowGlassTime: %#v", fill, doc)
		}
		_, gotFill := doc[islandFillKey]
		if gotFill != fill {
			t.Fatalf("1-key recovery fill=%v key presence = %v, want %v", fill, gotFill, fill)
		}
	}

	// A root carrying another key without SBDontLockEver keeps SBDontLockEver absent across fill toggles.
	otherRaw, err := plist.Marshal(map[string]any{"Custom": "keep"}, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, otherRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("other-key fill=false: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != string(otherRaw) {
		t.Fatalf("other-key fill=false modified plist")
	}
	if err := syncSpringBoardIslandFill(root, true); err != nil {
		t.Fatalf("other-key fill=true: %v", err)
	}
	doc, _ = readSpringBoardPlist(t, path)
	if doc["Custom"] != "keep" || doc[islandFillKey] != true {
		t.Fatalf("other-key fill=true mismatch: %#v", doc)
	}
	if _, ok := doc["SBDontLockEver"]; ok {
		t.Fatalf("other-key fill=true restored SBDontLockEver: %#v", doc)
	}
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("other-key fill=false after true: %v", err)
	}
	doc, _ = readSpringBoardPlist(t, path)
	if doc["Custom"] != "keep" || len(doc) != 1 {
		t.Fatalf("other-key fill=false mismatch: %#v", doc)
	}

	// XML plist stays XML and preserves unrelated keys.
	xmlRaw, err := plist.Marshal(map[string]any{"SBDontLockEver": true, "Custom": "keep"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, xmlRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := syncSpringBoardIslandFill(root, true); err != nil {
		t.Fatalf("xml fill=true: %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.XMLFormat || doc["SBDontLockEver"] != true || doc["Custom"] != "keep" || doc[islandFillKey] != true {
		t.Fatalf("xml fill=true mismatch: format=%d doc=%#v", format, doc)
	}
	if err := syncSpringBoardIslandFill(root, false); err != nil {
		t.Fatalf("xml fill=false: %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.XMLFormat || doc["SBDontLockEver"] != true || doc["Custom"] != "keep" {
		t.Fatalf("xml fill=false mismatch: format=%d doc=%#v", format, doc)
	}
	if _, ok := doc[islandFillKey]; ok {
		t.Fatalf("xml fill=false did not remove %s", islandFillKey)
	}
}

func TestSyncSpringBoardIslandFillCorruptAndSymlink(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, springBoardManagedRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		[]byte("bplist00truncated"),
		[]byte("<?xml version=\"1.0\"?><plist version=\"1.0\"><array><true/></array></plist>\n"),
	} {
		if err := os.WriteFile(path, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		for _, fill := range []bool{false, true} {
			if err := syncSpringBoardIslandFill(root, fill); err == nil {
				t.Fatalf("expected error for bad plist (fill=%v)", fill)
			}
			if got, _ := os.ReadFile(path); string(got) != string(bad) {
				t.Fatalf("corrupt plist was modified (fill=%v)", fill)
			}
		}
	}

	// Symlink target is rejected without touching the link target.
	outside := filepath.Join(t.TempDir(), "outside.plist")
	if err := writePlist(outside, map[string]any{"SBDontLockEver": true}); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := syncSpringBoardIslandFill(root, true); err == nil {
		t.Fatalf("expected error for symlinked plist")
	}
}

func TestJobCmdIslandFill(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, springBoardManagedRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(path, map[string]any{
		"SBDontLockEver": true,
		islandFillKey:    true,
	}); err != nil {
		t.Fatal(err)
	}

	// Omitting -island-fill leaves the key untouched.
	if err := jobCmd([]string{"-root", root}); err != nil {
		t.Fatalf("jobCmd default: %v", err)
	}
	doc, _ := readSpringBoardPlist(t, path)
	if doc["SBDontLockEver"] != true || doc[islandFillKey] != true {
		t.Fatalf("omitted -island-fill altered plist: %#v", doc)
	}

	// -island-fill no removes only the island key.
	if err := jobCmd([]string{"-root", root, "-island-fill", "no"}); err != nil {
		t.Fatalf("jobCmd no: %v", err)
	}
	doc, _ = readSpringBoardPlist(t, path)
	if doc["SBDontLockEver"] != true {
		t.Fatalf("jobCmd no lost SBDontLockEver: %#v", doc)
	}
	if _, ok := doc[islandFillKey]; ok {
		t.Fatalf("jobCmd no left %s: %#v", islandFillKey, doc)
	}

	// -island-fill yes restores the island key without losing SBDontLockEver.
	if err := jobCmd([]string{"-root", root, "-island-fill", "yes"}); err != nil {
		t.Fatalf("jobCmd yes: %v", err)
	}
	doc, _ = readSpringBoardPlist(t, path)
	if doc["SBDontLockEver"] != true || doc[islandFillKey] != true {
		t.Fatalf("jobCmd yes mismatch: %#v", doc)
	}
}

func TestSyncSpringBoardIslandFillPreservesGuestXattrs(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, springBoardManagedRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(path, map[string]any{
		"SBDontLockEver":      true,
		"SBDisallowGlassTime": true,
	}); err != nil {
		t.Fatal(err)
	}
	var wantMode [2]byte
	binary.LittleEndian.PutUint16(wantMode[:], 0o0444)
	var wantOwner [8]byte
	binary.LittleEndian.PutUint32(wantOwner[0:4], 501)
	binary.LittleEndian.PutUint32(wantOwner[4:8], 501)
	if err := unix.Setxattr(path, "user.idroid.mode", wantMode[:], 0); err != nil {
		if err == unix.ENOTSUP || err == unix.EOPNOTSUPP || err == unix.ENOSYS {
			t.Skipf("xattrs unsupported on test filesystem: %v", err)
		}
		t.Fatalf("set user.idroid.mode: %v", err)
	}
	if err := unix.Setxattr(path, "user.idroid.owner", wantOwner[:], 0); err != nil {
		t.Fatalf("set user.idroid.owner: %v", err)
	}

	for _, fill := range []bool{true, false} {
		if err := syncSpringBoardIslandFill(root, fill); err != nil {
			t.Fatalf("fill=%v: %v", fill, err)
		}
		var gotMode [2]byte
		n, err := unix.Lgetxattr(path, "user.idroid.mode", gotMode[:])
		if err != nil || n != len(wantMode) || !bytes.Equal(gotMode[:], wantMode[:]) {
			t.Fatalf("fill=%v user.idroid.mode lost: n=%d err=%v got=%x want=%x", fill, n, err, gotMode, wantMode)
		}
		var gotOwner [8]byte
		n, err = unix.Lgetxattr(path, "user.idroid.owner", gotOwner[:])
		if err != nil || n != len(wantOwner) || !bytes.Equal(gotOwner[:], wantOwner[:]) {
			t.Fatalf("fill=%v user.idroid.owner lost: n=%d err=%v got=%x want=%x", fill, n, err, gotOwner, wantOwner)
		}
	}
}

func TestDataCmdSpringBoardPreservesXMLAndRejectsSymlink(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	disks := filepath.Join(base, "disks")
	if err := os.MkdirAll(disks, 0o755); err != nil {
		t.Fatal(err)
	}
	// Existing non-empty disk0s1 lets makeDisk return without invoking ikernel.
	if err := os.WriteFile(filepath.Join(disks, "disk0s1"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	sysDir := filepath.Join(root, "System/Library/CoreServices")
	if err := os.MkdirAll(sysDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writePlist(filepath.Join(sysDir, "SystemVersion.plist"), map[string]any{
		"ProductBuildVersion": "24B156",
		"ProductVersion":      "27.2.1",
	}); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(root, springBoardManagedRelPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	xmlRaw, err := plist.Marshal(map[string]any{"Custom": "keep"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, xmlRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	// dataCmd -island-fill yes keeps XML format, Custom key, and 0600 mode while setting SBDontLockEver + fill.
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-island-fill", "yes"}); err != nil {
		t.Fatalf("dataCmd -island-fill yes: %v", err)
	}
	doc, format := readSpringBoardPlist(t, path)
	if format != plist.XMLFormat || doc["Custom"] != "keep" || doc["SBDontLockEver"] != true ||
		doc[islandFillKey] != true || len(doc) != 3 {
		t.Fatalf("dataCmd -island-fill yes mismatch: format=%d doc=%#v", format, doc)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("dataCmd mode changed: err=%v mode=%o", err, info.Mode().Perm())
	}

	// dataCmd -island-fill keep leaves an existing plist untouched while still preparing Data files.
	beforeKeep, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	purple := filepath.Join(root, "private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist")
	os.Remove(purple)
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-island-fill", "keep"}); err != nil {
		t.Fatalf("dataCmd -island-fill keep: %v", err)
	}
	if afterKeep, _ := os.ReadFile(path); !bytes.Equal(afterKeep, beforeKeep) {
		t.Fatalf("dataCmd -island-fill keep modified existing SpringBoard plist")
	}
	if _, err := os.Stat(purple); err != nil {
		t.Fatalf("dataCmd -island-fill keep skipped Data volume preparation: %v", err)
	}

	// dataCmd -lockscreen keeps XML + Custom, clears SBDontLockEver and island fill.
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-lockscreen"}); err != nil {
		t.Fatalf("dataCmd -lockscreen: %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.XMLFormat || doc["Custom"] != "keep" || len(doc) != 1 {
		t.Fatalf("dataCmd -lockscreen mismatch: format=%d doc=%#v", format, doc)
	}

	// dataCmd -island-fill keep on a fresh root still initializes SBDontLockEver.
	os.Remove(path)
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-island-fill", "keep"}); err != nil {
		t.Fatalf("dataCmd -island-fill keep (missing): %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.BinaryFormat || doc["SBDontLockEver"] != true || len(doc) != 1 {
		t.Fatalf("dataCmd -island-fill keep (missing) mismatch: format=%d doc=%#v", format, doc)
	}

	// dataCmd -lockscreen removes the plist when SBDontLockEver was its only key, and keeps it absent.
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-lockscreen"}); err != nil {
		t.Fatalf("dataCmd -lockscreen remove empty: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dataCmd -lockscreen did not remove empty plist: %v", err)
	}
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-lockscreen"}); err != nil {
		t.Fatalf("dataCmd -lockscreen missing noop: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("dataCmd -lockscreen recreated plist: %v", err)
	}

	// dataCmd -lockscreen -island-fill yes creates a fill-only plist without SBDontLockEver.
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-lockscreen", "-island-fill", "yes"}); err != nil {
		t.Fatalf("dataCmd -lockscreen -island-fill yes: %v", err)
	}
	doc, format = readSpringBoardPlist(t, path)
	if format != plist.BinaryFormat || doc[islandFillKey] != true || len(doc) != 1 {
		t.Fatalf("dataCmd -lockscreen -island-fill yes mismatch: format=%d doc=%#v", format, doc)
	}

	// Symlink at com.apple.springboard.plist is rejected without touching its target or failing boot.
	outside := filepath.Join(t.TempDir(), "outside.plist")
	outsideRaw, err := plist.Marshal(map[string]any{"Keep": "outside"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, outsideRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
	if err := dataCmd([]string{"-root", root, "-ikernel", "/nonexistent", "-island-fill", "yes"}); err != nil {
		t.Fatalf("dataCmd symlink should warn and succeed, got: %v", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink was replaced: err=%v info=%v", err, info)
	}
	if got, _ := os.ReadFile(outside); !bytes.Equal(got, outsideRaw) {
		t.Fatalf("symlink target was modified by dataCmd")
	}
}

func TestSeedManagedGlobalPrefs(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist")

	// Fresh phone/iPad root: seeds both keys.
	if err := seedManagedGlobalPrefs(root, false); err != nil {
		t.Fatal(err)
	}
	prefs := readDict(t, path)
	if prefs[deepFramebufferKey] != false || prefs[arkitPlaneMLKey] != false {
		t.Fatalf("fresh phone prefs = %#v", prefs)
	}

	// Existing root with XML plist (as written by GuestFiles.shallowFramebuffer) and an extra
	// key: merges arkitPlaneMLKey while keeping existing keys and user-overridden values.
	xml := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CAEnableDeepFramebuffer</key>
	<true/>
	<key>CustomKey</key>
	<string>keep</string>
</dict>
</plist>
`
	if err := os.WriteFile(path, []byte(xml), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := seedManagedGlobalPrefs(root, false); err != nil {
		t.Fatal(err)
	}
	prefs = readDict(t, path)
	if prefs[deepFramebufferKey] != true || prefs[arkitPlaneMLKey] != false || prefs["CustomKey"] != "keep" {
		t.Fatalf("merged prefs = %#v", prefs)
	}

	// Existing explicit override for arkitPlaneMLKey is preserved.
	if err := writePlist(path, map[string]any{deepFramebufferKey: false, arkitPlaneMLKey: true}); err != nil {
		t.Fatal(err)
	}
	if err := seedManagedGlobalPrefs(root, false); err != nil {
		t.Fatal(err)
	}
	prefs = readDict(t, path)
	if prefs[deepFramebufferKey] != false || prefs[arkitPlaneMLKey] != true {
		t.Fatalf("override changed: %#v", prefs)
	}

	// Watch root only seeds CAEnableDeepFramebuffer.
	watchRoot := t.TempDir()
	watchPath := filepath.Join(watchRoot, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist")
	if err := seedManagedGlobalPrefs(watchRoot, true); err != nil {
		t.Fatal(err)
	}
	prefs = readDict(t, watchPath)
	if prefs[deepFramebufferKey] != false {
		t.Fatalf("watch %s = %#v, want false", deepFramebufferKey, prefs[deepFramebufferKey])
	}
	if _, ok := prefs[arkitPlaneMLKey]; ok {
		t.Fatalf("watch unexpectedly seeded %s: %#v", arkitPlaneMLKey, prefs)
	}

	// Damaged or non-dictionary file is left untouched and returns a malformed error.
	for _, bad := range [][]byte{
		[]byte("not a plist"),
		[]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array/></plist>`),
	} {
		if err := os.WriteFile(path, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := seedManagedGlobalPrefs(root, false); !errors.Is(err, errMalformedManagedGlobalPrefs) {
			t.Fatalf("invalid plist %q: err = %v, want %v", bad, err, errMalformedManagedGlobalPrefs)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(bad) {
			t.Fatalf("invalid plist %q was modified: %q (%v)", bad, got, err)
		}
	}

	// fwprep job refreshes existing iOS roots at boot.
	jobRoot := t.TempDir()
	if err := jobCmd([]string{"-root", jobRoot}); err != nil {
		t.Fatalf("jobCmd: %v", err)
	}
	jobPrefs := readDict(t, filepath.Join(jobRoot, "private/var/Managed Preferences/mobile/.GlobalPreferences.plist"))
	if jobPrefs[deepFramebufferKey] != false || jobPrefs[arkitPlaneMLKey] != false {
		t.Fatalf("jobCmd managed global prefs = %#v", jobPrefs)
	}
}

func TestPrepareDataMalformedManagedGlobalPrefs(t *testing.T) {
	setupRoot := func(t *testing.T) (string, string) {
		t.Helper()
		base := t.TempDir()
		root := filepath.Join(base, "root")
		disks := filepath.Join(base, "disks")
		if err := os.MkdirAll(disks, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(disks, "disk0s1"), []byte{1}, 0o644); err != nil {
			t.Fatal(err)
		}
		sysVer := filepath.Join(root, "System/Library/CoreServices/SystemVersion.plist")
		if err := os.MkdirAll(filepath.Dir(sysVer), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := writePlist(sysVer, map[string]any{"ProductBuildVersion": "24B156"}); err != nil {
			t.Fatal(err)
		}
		managed := filepath.Join(root, "private/var/Managed Preferences/mobile")
		if err := os.MkdirAll(managed, 0o755); err != nil {
			t.Fatal(err)
		}
		return root, filepath.Join(managed, ".GlobalPreferences.plist")
	}

	// Malformed or non-dictionary managed preferences must be preserved and must not stop
	// prepareData from completing the rest of a scripted boot.
	for _, bad := range [][]byte{
		[]byte("not a plist"),
		[]byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array/></plist>`),
	} {
		root, path := setupRoot(t)
		if err := os.WriteFile(path, bad, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := prepareData(root, "", false, "no"); err != nil {
			t.Fatalf("prepareData failed on malformed prefs %q: %v", bad, err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != string(bad) {
			t.Fatalf("malformed prefs %q were modified: %q (%v)", bad, got, err)
		}
		for _, want := range []string{
			"private/var/mobile/Library/Preferences/com.apple.migration.plist",
			"private/var/db/com.apple.xpc.launchd/disabled.plist",
		} {
			if _, err := os.Stat(filepath.Join(root, want)); err != nil {
				t.Fatalf("prepareData did not create %s: %v", want, err)
			}
		}
	}

	// Real filesystem errors on the preferences path must still fail prepareData.
	root, path := setupRoot(t)
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := prepareData(root, "", false, "no"); err == nil {
		t.Fatal("prepareData succeeded when .GlobalPreferences.plist is a directory")
	} else if errors.Is(err, errMalformedManagedGlobalPrefs) {
		t.Fatalf("I/O error was misclassified as malformed: %v", err)
	}
}
