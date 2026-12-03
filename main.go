// cpass saves secrets in an encrypted vault that syncs through iCloud Drive
// and runs commands with them as environment variables.
package main

import (
	"fmt"
	"os"
)

// Set at release time via -ldflags "-X main.version=...".
var version = "dev"

const usage = `cpass - secrets as environment variables, synced through iCloud

Usage:
  cpass init                      create a vault (in iCloud Drive when available)
  cpass unlock                    unlock an existing vault on this Mac
  cpass lock                      forget this Mac's cached vault key
  cpass set NAME [VALUE]          save a secret (prompts if VALUE is omitted)
  cpass get NAME                  print a secret's value
  cpass ls [-l]                   list secret names
  cpass rm NAME...                delete secrets
  cpass run [-c CMD | CMD ARGS]   run a command with all secrets in its environment
  cpass env                       print 'export' lines (eval "$(cpass env)")
  cpass import FILE               load NAME=VALUE pairs from a .env file
  cpass passwd                    change the vault passphrase
  cpass path                      show the vault file location
  cpass version

Examples:
  cpass set OPENAI_API_KEY
  cpass run -c 'echo $OPENAI_API_KEY'     # single quotes: let cpass's shell expand it
  cpass run -- terraform plan
  cpass run --only AWS_ACCESS_KEY_ID,AWS_SECRET_ACCESS_KEY -- aws s3 ls

Environment:
  CPASS_VAULT   use this vault file instead of the default location
`

func fatalf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "cpass: "+format+"\n", a...)
	os.Exit(1)
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	cmd, rest := args[0], args[1:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(rest)
	case "unlock":
		err = cmdUnlock(rest)
	case "lock":
		err = cmdLock(rest)
	case "set", "add":
		err = cmdSet(rest)
	case "get":
		err = cmdGet(rest)
	case "ls", "list":
		err = cmdLs(rest)
	case "rm", "remove", "delete":
		err = cmdRm(rest)
	case "run":
		err = cmdRun(rest)
	case "env":
		err = cmdEnv(rest)
	case "import":
		err = cmdImport(rest)
	case "passwd":
		err = cmdPasswd(rest)
	case "path":
		p, _ := resolveVaultPath()
		fmt.Println(p)
	case "version", "--version", "-v":
		fmt.Println("cpass", version)
	case "help", "--help", "-h":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "cpass: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}
	if err != nil {
		fatalf("%v", err)
	}
}
