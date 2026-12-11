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
// the path leads. Lint reads from the folder and from nowhere else.
// Report.Files are the files as they are copied:
// the plan, and what it names, with pkiconf.PINRedacted in the place of a
// PIN that is written in a token configuration. The plan digest
// (evidence.Digest) is the SHA-256 of a listing of these files, a line
// with the digest and the path of each. Lint reads every file once, so the digest of a
// report is of the contents its findings are about. No file of a report
// has a PIN: a plan with one that is not taken out, in a token
// configuration or in the URI of the key of a CA (pin-value), has an
// error, no files and no digest.
//
// A new plan is made from a template (Templates, NewPlan): a root and two
// issuing levels, an issuing CA under a root that exists, a root only, or
// the request of a CA that somebody else signs. A NewPlanRequest has the
// answers of the wizard, and NewDraft makes the files of the plan from
// them without writing one: the plan, a CSR profile for every key and the
// CA configuration, and the copies of what the plan needs from other
// places, the configuration of the providers with its token
// configurations and the certificate and the key reference of a CA that
// is not made by the plan. A file that is not what it is taken for is not
// copied, and a file with a key in plain never, nor a key reference whose
// URI has a PIN. The draft has the check of the plan as it will be
// (Draft.Report), and Draft.Save writes the folder only for a plan a
// rehearsal would take, and only the files that were checked: a draft
// that was changed since is refused. The files are created through the
// new folder, so no path and no link leads a file out of it.
//
// The engine of the sessions, the rehearsal and the preflight are not
// built yet (PLAN.md, M5).
//
// The package does not import Bubble Tea.
package ceremony
