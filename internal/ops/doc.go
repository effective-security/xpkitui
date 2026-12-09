// Package ops has one typed operation for each command of hsm-tool and
// xpki-tool: a request, a result, and the calls into the xpki packages that
// the command makes. The program never runs the tools and does not import
// their code.
//
// Every operation has the same shape:
//
//   - a request, a struct whose Validate needs no provider, so that a form
//     can show what is wrong while the operator types;
//   - a method of Runner that takes a context and the request and returns a
//     typed result, which a screen draws;
//   - errors wrapped with cockroachdb/errors, with a cause that errors.Is
//     finds (ErrTokenNotFound, ErrNotConfirmed, ErrOutputExists,
//     ErrOutputRequired, provider.ErrNoSession and those of cryptoprov).
//
// A Runner works on the provider session of the program (package provider).
// What a screen may not decide is decided here: the key that is destroyed is
// the one whose label was typed, and a private key in plain goes to a file
// with mode 0600 and into no result.
//
// Commands lists where the function of every command, flag and argument of
// the tools is in the operations. The parity test compares it with the
// command line of the tools, so a flag that xpki adds has to get a place
// before the dependency can be updated.
//
// The package does not import Bubble Tea.
package ops
