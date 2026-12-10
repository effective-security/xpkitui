// Package pkitest has a small PKI for tests: a root, a CA it signed and a
// certificate of that CA, with an HTTP server on the loopback interface
// that has the CRL of the CA, answers for it as an OCSP responder and has
// its certificate. The certificate names the three addresses, so that a
// test of a fetch or of a validation asks a server of its own and no
// other.
//
// The keys are made for the test and are in memory only.
package pkitest
