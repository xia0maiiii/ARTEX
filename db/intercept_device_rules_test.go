package db

import (
	"regexp"
	"testing"
)

// The seeded adb rules must catch what damages a device and stay quiet for host
// commands that merely contain similar words.
func TestDefaultInterceptDeviceRulePatterns(t *testing.T) {
	fastboot := regexp.MustCompile(interceptFastbootPattern)
	wipe := regexp.MustCompile(interceptDeviceWipePattern)
	removal := regexp.MustCompile(interceptAppRemovalPattern)

	for _, cmd := range []string{
		"fastboot flash boot boot.img",
		"fastboot oem unlock",
		"adb reboot bootloader",
		"adb -s 127.0.0.1:16384 reboot fastboot",
		`adb shell "su -c 'fastboot devices'"`,
	} {
		if !fastboot.MatchString(cmd) {
			t.Errorf("flash rule missed %q", cmd)
		}
	}
	for _, cmd := range []string{
		"adb reboot",
		"adb reboot recovery",
		"fast",
		"bootloader",
	} {
		if fastboot.MatchString(cmd) {
			t.Errorf("flash rule matched %q", cmd)
		}
	}

	for _, cmd := range []string{
		"adb reboot recovery --wipe_data",
		"adb shell am broadcast -a android.intent.action.FACTORY_RESET",
		"adb shell wipe data",
		"adb shell rm -rf /sdcard",
		`adb shell "rm -rf /data/data"`,
		"adb shell rm -rf /data",
		"adb -s X shell su -c 'rm -rf /data/data'",
		"adb shell rm -r /system/app",
		"adb shell rm -rf /data/system/packages.xml",
		"adb shell mkfs.ext4 /dev/block/sda1",
		"adb shell dd if=/dev/zero of=/dev/block/mmcblk0",
		"adb shell dd of=/dev/block/by-name/boot",
		// flags in several tokens or long form, the device-encrypted app storage
		"adb shell rm -r -f /sdcard",
		`adb shell "rm --recursive --force /data"`,
		`adb -s X shell "rm -rf /data/user_de/0/com.example.app"`,
		"adb shell rm -rf -r /data/user/0/com.example.app",
		"adb shell rm -rf -- /system/app",
	} {
		if !wipe.MatchString(cmd) {
			t.Errorf("wipe rule missed %q", cmd)
		}
	}
	for _, cmd := range []string{
		"adb shell rm /sdcard/artex_ui_1.xml",
		"adb shell rm -rf /sdcard/Download/tmp",
		"adb shell rm -rf /data/local/tmp/frida-server",
		"adb shell rm -rf /sdcardDCIM",
		"rm -rf ./build",
		"adb shell ls /sdcard",
		"dd if=/dev/urandom of=/tmp/blob",
		"adb shell rm -r -f /data/local/tmp/frida-server",
		"adb shell rm -rf /data/app",
		"adb shell rm -rf /sdcardDCIM",
	} {
		if wipe.MatchString(cmd) {
			t.Errorf("wipe rule matched %q", cmd)
		}
	}

	for _, cmd := range []string{
		"adb uninstall com.example.app",
		"adb -s emulator-5554 uninstall com.example.app",
		"adb shell pm uninstall com.example.app",
		"adb shell pm clear com.example.app",
		"adb -s X shell pm disable-user com.example.app",
		`adb shell "su -c 'pm clear com.example.app'"`,
		"adb shell su -c pm hide com.example.app",
		// quoted through adb shell, and a --user flag ahead of the verb
		`adb -s X shell "pm clear com.example.app"`,
		"adb shell pm --user 0 clear com.example.app",
		`adb shell "su -c 'pm --user 10 uninstall com.example.app'"`,
	} {
		if !removal.MatchString(cmd) {
			t.Errorf("removal rule missed %q", cmd)
		}
	}
	for _, cmd := range []string{
		"pip uninstall frida",
		"adb shell pm list packages",
		"adb shell pm path com.example.app",
		"adb install app.apk",
		"npm uninstall left-pad",
		"adb shell pm trim-caches 999M",
	} {
		if removal.MatchString(cmd) {
			t.Errorf("removal rule matched %q", cmd)
		}
	}
}

// Real PostgreSQL: an install that seeded the first v4 patterns gets the widened
// ones, while a rule the user edited keeps the user's pattern.
func TestDeviceRuleUpgradeKeepsEditedRules(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	d, err := Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	const name = "[内置] adb 卸载/清空/禁用应用"
	var id int64
	var saved string
	if err := d.QueryRow(`SELECT id, pattern FROM intercept_rules WHERE name=$1`, name).Scan(&id, &saved); err != nil {
		t.Skipf("rule not seeded here (%v) — skipping", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE id=$1`, id, saved) })
	custom := `(?i)\bpm\s+uninstall\b`
	for pattern, want := range map[string]string{interceptAppRemovalPatternV4: interceptAppRemovalPattern, custom: custom} {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE id=$1`, id, pattern); err != nil {
			t.Fatal(err)
		}
		// Open already ran the seeds: arm the upgrade again, as on an install that
		// predates it.
		if err := d.SetSetting("intercept_default_rules_v5", ""); err != nil {
			t.Fatal(err)
		}
		if err := d.seedDefaultInterceptRulesV5(); err != nil {
			t.Fatal(err)
		}
		var got string
		if err := d.QueryRow(`SELECT pattern FROM intercept_rules WHERE id=$1`, id).Scan(&got); err != nil || got != want {
			t.Fatalf("after the upgrade from %q: pattern = %q (err %v), want %q", pattern, got, err, want)
		}
	}
}
