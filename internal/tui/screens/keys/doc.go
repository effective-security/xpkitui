// Package keys is the Keys workspace: the keys of a token of the provider
// that is open, page by page, with a filter; the description of one key,
// with its public key and its tags when they are asked for; the generation
// of a key; and the destruction of one, after its label was typed.
//
// The workspace decides nothing about a key. It fills a request of
// internal/ops from a form or from the row under the cursor, starts it as
// an operation and draws the result. The label that is typed to destroy a
// key is compared in ops, not here.
//
// The keys are read when the workspace is shown (kit.ShownMsg), not when a
// provider is opened: a listing can cost a request for every key.
package keys
