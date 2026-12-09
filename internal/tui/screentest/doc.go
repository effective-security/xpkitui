// Package screentest drives one workspace in a test as the root model
// does, without the root model and without a terminal.
//
// It differs from tuitest.Drive in one thing: an operation
// (kit.StartOperation) runs to its end before the next message is given,
// however long it takes. A test of a workspace that generates a key waits
// for the key, and not for a timeout.
//
// Holds looks through a value for a secret. A test of a workspace that is
// given a PIN shows with it that the model does not keep the PIN.
package screentest
