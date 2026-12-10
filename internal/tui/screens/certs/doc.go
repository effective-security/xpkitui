// Package certs is the Certificates workspace: a new key with its
// certificate request, the signature of a request by a CA, and both in a
// row, or a root that signs itself.
//
// An action is a form, a review and a result. The form names the files,
// which are picked in the browser and remembered in the state file. When
// it is confirmed, an operation reads the files and returns what would be
// signed and by which key (ops.ReviewCSR, ops.ReviewRoot, ops.ReviewSign):
// nothing is created by it. The approval page shows that review and asks
// for the word. For a certificate the review has the certificate itself,
// signed in the memory of the program (ops.CertPreview): the page says in
// a few lines what it is, and has the whole of it as its last part. What the operator types is given to ops.Approve, and only
// the approval it returns starts the operation in which the key signs.
// The workspace holds no rule of its own about the word: it can not start
// a signature without it, because the functions of ops that sign refuse
// to run without the approval of the request they are given.
//
// The workspace decides nothing about a certificate. What it draws, the
// warnings as well, is what ops returned.
package certs
