package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/sidpremkumar/cpass/internal/keychain"
	"github.com/sidpremkumar/cpass/internal/vault"
)

func cmdInit(args []string) error {
	path, isICloud := resolveVaultPath()
	if exists(path) {
		return fmt.Errorf("a vault already exists at %s; use `cpass unlock` to use it on this Mac", path)
	}
	pw, err := promptSecret("Choose a vault passphrase: ")
	if err != nil {
		return err
	}
	if len(pw) < minPassphrase {
		return fmt.Errorf("passphrase must be at least %d characters", minPassphrase)
	}
	again, err := promptSecret("Repeat passphrase: ")
	if err != nil {
		return err
	}
	if string(pw) != string(again) {
		return errors.New("passphrases do not match")
	}

	f, key, err := vault.New(pw, vault.DefaultKDF())
	if err != nil {
		return err
	}
	if err := f.Save(path); err != nil {
		return err
	}
	if err := keychain.Set(keychainService, f.ID, "cpass vault key", key); err != nil {
		return err
	}

	fmt.Printf("Created vault at %s\n", path)
	if isICloud {
		fmt.Println("It lives in iCloud Drive, so it will sync to your other Macs.")
		fmt.Println("On each of them, install cpass and run `cpass unlock` once.")
	} else if os.Getenv("CPASS_VAULT") != "" {
		fmt.Println("Using the path from CPASS_VAULT; cpass will not sync it unless that folder syncs.")
	} else {
		fmt.Println("iCloud Drive was not found, so this vault is local only.")
		fmt.Println("Enable iCloud Drive and move the file to sync it, or set CPASS_VAULT.")
	}
	return nil
}

func cmdUnlock(args []string) error {
	_, f, err := loadFile()
	if err != nil {
		return err
	}
	if _, err := unlockWithPassphrase(f); err != nil {
		return err
	}
	fmt.Println("Unlocked. This Mac will not ask for the passphrase again.")
	return nil
}

func cmdLock(args []string) error {
	_, f, err := loadFile()
	if err != nil {
		return err
	}
	if err := keychain.Delete(keychainService, f.ID); err != nil && !errors.Is(err, keychain.ErrNotFound) {
		return err
	}
	fmt.Println("Locked. The next command will ask for the passphrase.")
	return nil
}

func cmdSet(args []string) error {
	if len(args) == 0 || len(args) > 2 {
		return errors.New("usage: cpass set NAME [VALUE]   (or NAME=VALUE)")
	}
	name := args[0]
	var value string
	hasValue := false
	if len(args) == 2 {
		value, hasValue = args[1], true
	} else if i := strings.IndexByte(name, '='); i > 0 {
		name, value, hasValue = name[:i], name[i+1:], true
	}
	if err := validName(name); err != nil {
		return err
	}

	if !hasValue {
		if isTerminal(os.Stdin) {
			b, err := promptSecret(fmt.Sprintf("Value for %s: ", name))
			if err != nil {
				return err
			}
			value = string(b)
		} else {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			value = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
		}
	}
	if value == "" {
		return errors.New("empty value; use `cpass rm` to delete a secret")
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	_, existed := s.secrets[name]
	if err := s.update(func(m vault.Secrets) error {
		m[name] = vault.Secret{Value: value, Updated: time.Now().UTC()}
		return nil
	}); err != nil {
		return err
	}
	if existed {
		fmt.Fprintf(os.Stderr, "Updated %s\n", name)
	} else {
		fmt.Fprintf(os.Stderr, "Saved %s\n", name)
	}
	return nil
}

func cmdGet(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cpass get NAME")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	sec, ok := s.secrets[args[0]]
	if !ok {
		return fmt.Errorf("no secret named %s", args[0])
	}
	fmt.Println(sec.Value)
	return nil
}

func cmdLs(args []string) error {
	long := len(args) == 1 && (args[0] == "-l" || args[0] == "--long")
	if len(args) > 0 && !long {
		return errors.New("usage: cpass ls [-l]")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	if long {
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for _, n := range s.secrets.Names() {
			fmt.Fprintf(w, "%s\t%s\n", n, s.secrets[n].Updated.Local().Format("2006-01-02 15:04"))
		}
		return w.Flush()
	}
	for _, n := range s.secrets.Names() {
		fmt.Println(n)
	}
	return nil
}

func cmdRm(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: cpass rm NAME...")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	for _, n := range args {
		if _, ok := s.secrets[n]; !ok {
			return fmt.Errorf("no secret named %s", n)
		}
	}
	if err := s.update(func(m vault.Secrets) error {
		for _, n := range args {
			delete(m, n)
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Removed %s\n", strings.Join(args, ", "))
	return nil
}

func cmdRun(args []string) error {
	var shellCmd string
	var haveShell bool
	var only map[string]bool

	i := 0
parse:
	for i < len(args) {
		switch a := args[i]; {
		case a == "-c":
			if i+1 >= len(args) {
				return errors.New("-c needs a command string")
			}
			shellCmd, haveShell = args[i+1], true
			i += 2
			break parse
		case a == "--only":
			if i+1 >= len(args) {
				return errors.New("--only needs a comma-separated list of names")
			}
			only = map[string]bool{}
			for _, n := range strings.Split(args[i+1], ",") {
				only[strings.TrimSpace(n)] = true
			}
			i += 2
		case a == "--":
			i++
			break parse
		case strings.HasPrefix(a, "-"):
			return fmt.Errorf("unknown flag %s", a)
		default:
			break parse
		}
	}
	rest := args[i:]
	if !haveShell && len(rest) == 0 {
		return errors.New("usage: cpass run [--only A,B] (-c 'CMD' | -- CMD ARGS...)")
	}

	s, err := openStore()
	if err != nil {
		return err
	}
	for n := range only {
		if _, ok := s.secrets[n]; !ok {
			return fmt.Errorf("no secret named %s", n)
		}
	}

	env := os.Environ()
	for _, n := range s.secrets.Names() {
		if only != nil && !only[n] {
			continue
		}
		env = append(env, n+"="+s.secrets[n].Value)
	}

	var argv []string
	if haveShell {
		argv = append([]string{"/bin/sh", "-c", shellCmd}, rest...)
	} else {
		argv = rest
	}
	bin, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	// Replace this process so signals, exit codes and TTY behave natively.
	return syscall.Exec(bin, argv, env)
}

func cmdEnv(args []string) error {
	s, err := openStore()
	if err != nil {
		return err
	}
	for _, n := range s.secrets.Names() {
		fmt.Printf("export %s=%s\n", n, shQuote(s.secrets[n].Value))
	}
	return nil
}

func shQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
}

func cmdImport(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: cpass import FILE")
	}
	fh, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer fh.Close()

	pairs, err := parseDotenv(fh)
	if err != nil {
		return err
	}
	if len(pairs) == 0 {
		return errors.New("no NAME=VALUE pairs found")
	}
	s, err := openStore()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if err := s.update(func(m vault.Secrets) error {
		for k, v := range pairs {
			m[k] = vault.Secret{Value: v, Updated: now}
		}
		return nil
	}); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Imported %d secrets from %s\n", len(pairs), filepath.Base(args[0]))
	return nil
}

func parseDotenv(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for ln := 1; sc.Scan(); ln++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected NAME=VALUE", ln)
		}
		k = strings.TrimSpace(k)
		if err := validName(k); err != nil {
			return nil, fmt.Errorf("line %d: %w", ln, err)
		}
		v = strings.TrimSpace(v)
		switch {
		case len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"':
			v = unescapeDouble(v[1 : len(v)-1])
		case len(v) >= 2 && v[0] == '\'' && v[len(v)-1] == '\'':
			v = v[1 : len(v)-1]
		default:
			if j := strings.Index(v, " #"); j >= 0 {
				v = strings.TrimSpace(v[:j])
			}
		}
		out[k] = v
	}
	return out, sc.Err()
}

// unescapeDouble handles the escapes dotenv files use inside double quotes.
func unescapeDouble(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '"', '\\':
			b.WriteByte(s[i])
		default:
			b.WriteByte('\\')
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func cmdPasswd(args []string) error {
	s, err := openStore()
	if err != nil {
		return err
	}
	pw, err := promptSecret("New passphrase: ")
	if err != nil {
		return err
	}
	if len(pw) < minPassphrase {
		return fmt.Errorf("passphrase must be at least %d characters", minPassphrase)
	}
	again, err := promptSecret("Repeat new passphrase: ")
	if err != nil {
		return err
	}
	if string(pw) != string(again) {
		return errors.New("passphrases do not match")
	}
	f, err := vault.Load(s.path)
	if err != nil {
		return err
	}
	if err := f.ChangePassphrase(s.key, pw); err != nil {
		return err
	}
	if err := f.Save(s.path); err != nil {
		return err
	}
	fmt.Println("Passphrase changed. Other Macs keep working until you run `cpass lock` there.")
	return nil
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}
