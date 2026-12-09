// Package providertest has a provider that stands for a PKCS#11 module in
// tests: tokens, a PIN, a list of keys, and no module to load. A test gives
// its loader to provider.Options.Loaders and a file of its own as the
// module of a token configuration.
//
// The keys are kept in memory. Unlike the in-memory provider of xpki, the
// provider gives the URI of a key and not the key, as a token does.
package providertest
