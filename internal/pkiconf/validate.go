package pkiconf

import (
	"context"

	"github.com/cockroachdb/errors"

	"github.com/effective-security/xpkitui/internal/provider"
)

// Validation is the result of checking a provider configuration at the
// three levels of DESIGN.md, section 6.1.
type Validation struct {
	// Source is what was checked.
	Source provider.Source
	// Reports are the checks of the files, without a provider: of the
	// configuration, then of every token configuration that was added.
	// The provider in memory has no file and no report.
	Reports []*ProviderReport
	// Live is what the providers answered; nil when the level did not
	// run, and NotLive says why.
	Live    *LiveReport
	NotLive string
	// Findings are the findings of all levels.
	Findings Findings
}

// Why the live level did not run.
const (
	notOpen    = "no provider is open"
	notThisOne = "the providers that are open are of another configuration"
)

// Validate checks the configuration of src and the token configurations
// added to it at the syntax and the static level, and at the live level
// when session is a session that was opened from the same configuration.
// It opens and closes nothing.
//
// A file that cannot be read, or is no configuration, is a finding. The
// error is for a context that ended.
func Validate(ctx context.Context, src provider.Source, session *provider.Session, opts Options) (*Validation, error) {
	v := &Validation{
		Source: src,
	}
	config := src.Config
	if config == "" {
		config = provider.InMemory
	}
	v.Source.Config = config

	check := func(path string, lint func(string, Options) (*ProviderReport, error)) error {
		if err := ctx.Err(); err != nil {
			return errors.WithStack(err)
		}
		report, err := lint(path, opts)
		if err != nil {
			report = &ProviderReport{
				Path: path,
				Findings: Findings{
					{
						Severity: Error,
						Rule:     RuleSyntax,
						File:     path,
						Message:  unreadable(err),
					},
				},
			}
		}
		v.Reports = append(v.Reports, report)
		v.Findings = append(v.Findings, report.Findings...)
		return nil
	}
	if config != provider.InMemory {
		if err := check(config, LintProviderConfig); err != nil {
			return nil, err
		}
	}
	for _, path := range src.Additional {
		if err := check(path, LintToken); err != nil {
			return nil, err
		}
	}

	switch {
	case session == nil:
		v.NotLive = notOpen
	case session.Config() != config:
		v.NotLive = notThisOne
	default:
		// a session that was closed meanwhile answers nothing: its lists
		// are findings
		live, err := CheckLive(ctx, session)
		if err != nil {
			return nil, err
		}
		v.Live = live
		v.Findings = append(v.Findings, live.Findings...)
	}
	return v, nil
}

// unreadable says why a file was not checked, without its path: the
// finding has it.
func unreadable(err error) string {
	switch {
	case errors.Is(err, provider.ErrNotConfiguration):
		return "the file is neither a crypto configuration nor a token configuration"
	case errors.Is(err, ErrTooLarge):
		return "the file is too large for a configuration"
	case errors.Is(err, ErrNotRegular):
		return "not a regular file"
	}
	return "the file cannot be read: " + pathError(err)
}
