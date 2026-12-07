package envfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("# c\nONEACTION_A=1\nexport ONEACTION_B=\"two\"\nONEACTION_C=from-file\n"), 0o600)
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	_ = os.Chdir(dir)
	t.Setenv("ONEACTION_C", "from-env")
	if _, err := Load(); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("ONEACTION_A") != "1" || os.Getenv("ONEACTION_B") != "two" || os.Getenv("ONEACTION_C") != "from-env" {
		t.Fatal("unexpected values")
	}
}
