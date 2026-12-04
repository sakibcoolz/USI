// Command migrate is the dedicated schema command. Run it as one controlled
// deployment step, never from every API replica.
//
//	usi-migrate up      apply pending migrations
//	usi-migrate status  list migrations and when each was applied
//	usi-migrate seed    load development fixtures (refused in staging and production)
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

	"github.com/sakibcoolz/USI/internal/config"
	"github.com/sakibcoolz/USI/internal/platform/database"
	"github.com/sakibcoolz/USI/internal/platform/migrate"
	"github.com/sakibcoolz/USI/migrations"
	"github.com/sakibcoolz/USI/seeds"
)

const usage = "usage: usi-migrate up|status|seed"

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
	if len(args) != 1 {
		return errors.New(usage)
	}
	cmd := args[0]
	if cmd != "up" && cmd != "status" && cmd != "seed" {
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
	}
	return nil
}
