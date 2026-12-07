// Package envfile loads KEY=VALUE lines from a local .env file into the
// process environment, without overriding variables that are already set.
// It looks in the working directory and its parent, so running from
// backend/ or scanner/ picks up the repository-root .env.
package envfile

import (
	"bufio"
	"os"
	"strings"
)

func Load() (string, error) {
	for _, p := range []string{".env", "../.env"} {
		f, err := os.Open(p)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return "", err
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
			v = strings.Trim(strings.TrimSpace(v), `"'`)
			if _, set := os.LookupEnv(k); !set {
				_ = os.Setenv(k, v)
			}
		}
		return p, sc.Err()
	}
	return "", nil
}
