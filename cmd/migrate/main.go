// Command migrate is the dedicated schema command. Run it as one controlled
// deployment step, never from every API replica.
//
//	usi-migrate up      apply pending migrations
//	usi-migrate status  list migrations and when each was applied
//	usi-migrate seed    load development fixtures (refused in staging and production)
//	usi-migrate platform-admin grant <email> [note]
//	usi-migrate platform-admin revoke <email>
//	                    grant or revoke platform administration (ADR 0003)
//
// It reads the same environment configuration as the API (DATABASE_URL,
// APP_ENV, ...).
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sakibcoolz/USI/internal/apperr"
	"github.com/sakibcoolz/USI/internal/config"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/internal/platformadmin"
	"github.com/sakibcoolz/USI/migrations"
	"github.com/sakibcoolz/USI/seeds"
)

const usage = "usage: usi-migrate up|status|seed | platform-admin grant <email> [note] | platform-admin revoke <email>"

// ErrSeedRefused is returned when seeding a deployed environment.
var ErrSeedRefused = errors.New("seed refused: APP_ENV is staging or production")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Args[1:], os.LookupEnv, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "usi-migrate:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, lookup config.LookupFunc, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	cmd := args[0]
	switch cmd {
	case "up", "status", "seed":
		if len(args) != 1 {
			return errors.New(usage)
		}
	case "platform-admin":
		if err := checkPlatformAdminArgs(args[1:]); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown command %q; %s", cmd, usage)
	}

	cfg, err := config.Load(lookup)
	if err != nil {
		return err
	}
	if cmd == "seed" && cfg.IsDeployed() {
		return ErrSeedRefused
	}

	db, err := database.Open(cfg.DatabaseURL.Reveal(), database.PoolConfig{
		MaxOpenConns: 2, MaxIdleConns: 1, ConnMaxLifetime: time.Minute,
	})
	if err != nil {
		return err
	}
	defer db.Close()

	runner, err := migrate.New(db, migrations.FS)
	if err != nil {
		return err
	}

	switch cmd {
	case "up":
		applied, err := runner.Up(ctx)
		for _, v := range applied {
			fmt.Fprintf(out, "applied %04d\n", v)
		}
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "schema at version %04d (%d applied this run)\n", runner.Latest(), len(applied))
	case "status":
		statuses, err := runner.Status(ctx)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			when := "pending"
			if s.AppliedAt != nil {
				when = s.AppliedAt.UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(out, "%04d_%-24s %s\n", s.Version, s.Name, when)
		}
	case "seed":
		if err := runner.PingContext(ctx); err != nil {
			return fmt.Errorf("seed requires a fully migrated schema (run `up` first): %w", err)
		}
		if err := seeds.Apply(ctx, db); err != nil {
			return err
		}
		fmt.Fprintln(out, "development seeds applied")
	case "platform-admin":
		if err := runner.PingContext(ctx); err != nil {
			return fmt.Errorf("platform-admin requires a fully migrated schema (run `up` first): %w", err)
		}
		return platformAdmin(ctx, db, args[1:], out)
	}
	return nil
}

func checkPlatformAdminArgs(args []string) error {
	if len(args) < 2 {
		return errors.New(usage)
	}
	switch args[0] {
	case "grant":
		if len(args) > 3 {
			return errors.New(usage)
		}
	case "revoke":
		if len(args) != 2 {
			return errors.New(usage)
		}
	default:
		return fmt.Errorf("unknown platform-admin action %q; %s", args[0], usage)
	}
	return nil
}

func platformAdmin(ctx context.Context, ex database.Executor, args []string, out io.Writer) error {
	action, email := args[0], args[1]
	var (
		changed bool
		err     error
	)
	if action == "grant" {
		note := ""
		if len(args) == 3 {
			note = args[2]
		}
		changed, err = platformadmin.Grant(ctx, ex, email, note)
	} else {
		changed, err = platformadmin.Revoke(ctx, ex, email)
	}
	if errors.Is(err, apperr.ErrNotFound) {
		return fmt.Errorf("no user with email %q", email)
	}
	if err != nil {
		return err
	}
	switch {
	case action == "grant" && changed:
		fmt.Fprintln(out, "platform admin granted")
	case action == "grant":
		fmt.Fprintln(out, "already a platform admin; grant unchanged")
	case changed:
		fmt.Fprintln(out, "platform admin revoked")
	default:
		fmt.Fprintln(out, "not a platform admin; nothing revoked")
	}
	return nil
}
