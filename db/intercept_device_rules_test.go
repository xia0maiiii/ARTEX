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
