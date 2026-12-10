// Package ceremony has the plan of a key ceremony: the script that is
// reviewed, checked and rehearsed before the day, and that the sessions
// run (Documentation/design/ceremony.md).
//
// A plan is a folder with the file ceremony.yaml (PlanFile) and the files
// it names: the configuration of the providers, the CA configuration with
// the certificate profiles, the CSR profiles, and the request, the
// certificate and the key reference of what is not made by the plan. Plan
// is the schema, version 1: roots, which a request session makes in one
// step, requests, which a request session makes and a signing session
// signs, signings and bundles.
//
// Lint reads a plan and returns a Report with findings of package
// pkiconf, each with its file and line. It is strict: a key the schema
// does not have is an error, with the key that was meant. It checks every
// file the plan names with the rules of pkiconf, and then the plan as a
// whole: that every provider, issuer, profile and file is there, that no
// two entries write one file or give two keys one label, that a
// certificate profile fits what the plan uses it for (a CA, the key, the
// issuer, the path length and the validity along the chain), that the key
// of a CA does not land in a file, and that a provider makes the key that
// is asked of it, as far as that is known without asking the provider.
// Lint loads no provider and no PKCS#11 module and reads no PIN file.
//
// Some findings are about the machine and not about the plan (SiteRule):
// the file of a PKCS#11 module, the file of a PIN. They block a session
// and not a rehearsal, which runs on any machine and loads no provider of
// the plan (Report.BlocksSession, Report.BlocksRehearsal). The key of a
// CA that a request asks for in plain blocks a session too, and not a
// rehearsal, which writes no key.
//
// Every file of a plan is inside its folder, because a session copies the
// plan into its evidence: by its path, and by where a symbolic link on
// the path leads. Lint reads from the folder and from nowhere else. Report.Files are the files as they are copied:
// the plan, and what it names, with pkiconf.PINRedacted in the place of a
// PIN that is written in a token configuration. The plan digest (Digest)
// is the SHA-256 of the Listing of these files, a line with the digest
// and the path of each. Lint reads every file once, so the digest of a
// report is of the contents its findings are about.
//
// The engine of the sessions, the rehearsal and the preflight are not
// built yet (PLAN.md, M5).
//
// The package does not import Bubble Tea.
package ceremony
