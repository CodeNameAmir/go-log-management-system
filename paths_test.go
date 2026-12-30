package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHasPortableMarker(t *testing.T) {
	dir := t.TempDir()
	if hasPortableMarker(dir) {
		t.Fatal("expected empty temp dir not to have portable marker")
	}

	if err := os.WriteFile(filepath.Join(dir, "logs.db"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasPortableMarker(dir) {
		t.Fatal("expected dir with logs.db to have portable marker")
	}
}

func TestIsDirWritable(t *testing.T) {
	dir := t.TempDir()
	if !isDirWritable(dir) {
		t.Fatal("expected temp dir to be writable")
	}
}

func TestIsInstalledBinaryDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		pf := os.Getenv("ProgramFiles")
		if pf != "" && !isInstalledBinaryDir(filepath.Join(pf, "LogBook")) {
			t.Fatal("expected ProgramFiles subdir to be treated as installed dir")
		}
		return
	}

	for _, dir := range []string{"/usr/bin", "/usr/local/bin", "/opt/logbook"} {
		if !isInstalledBinaryDir(dir) {
			t.Errorf("expected %q to be treated as installed dir", dir)
		}
	}
	if isInstalledBinaryDir("/home/user/Downloads/logbook-portable") {
		t.Error("expected user Downloads dir not to be treated as installed dir")
	}
}

func TestDefaultUserAppDirs(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("XDG env test only applies on linux")
	}
	dataHome := t.TempDir()
	cfgHome := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	dirs := defaultUserAppDirs()
	if dirs.dataDir != filepath.Join(dataHome, appName) {
		t.Errorf("dataDir = %q, want %q", dirs.dataDir, filepath.Join(dataHome, appName))
	}
	if dirs.configDir != filepath.Join(cfgHome, appName) {
		t.Errorf("configDir = %q, want %q", dirs.configDir, filepath.Join(cfgHome, appName))
	}
	if dirs.portable {
		t.Error("expected defaultUserAppDirs().portable to be false")
	}
}

func TestResolveAppDirsRespectsAppImageEnv(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("AppImage test only applies on linux")
	}
	dataHome := t.TempDir()
	cfgHome := t.TempDir()
	t.Setenv("APPIMAGE", "/tmp/logbook.AppImage")
	t.Setenv("XDG_DATA_HOME", dataHome)
	t.Setenv("XDG_CONFIG_HOME", cfgHome)

	dirs := resolveAppDirs()
	if dirs.portable {
		t.Fatal("expected AppImage mode not to be portable")
	}
	if !strings.HasSuffix(dirs.dataDir, filepath.Join(string(os.PathSeparator), appName)) {
		t.Errorf("unexpected dataDir: %q", dirs.dataDir)
	}
}
