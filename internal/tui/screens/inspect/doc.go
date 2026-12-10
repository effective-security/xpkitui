// Package inspect is the Inspect workspace: what xpki-tool does. It shows
// a folder with the kind of every file, and a certificate or a chain, a
// certificate request, a CRL or an OCSP response as xpki-tool prints it,
// from a file or from pasted PEM. From a certificate it validates the
// chain, fetches the CRL and asks the OCSP responder, and it saves what
// it got.
//
// The workspace decides nothing about a certificate: every view and every
// check is an operation of package ops. It makes no request the operator
// did not start: before a fetch it shows the addresses that are asked, and
// a validation asks the network only when its form says so. The timeout
// and the proxy of a request are the settings of About.
//
// A file is read by a command and a request to the network is an
// operation of the root model, which can be cancelled. Text of a file, of
// a certificate, of an address and of an error is sanitized where it is
// drawn; a private key is never shown, and what was pasted is dropped
// when its view is left.
package inspect
