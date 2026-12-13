package app

// unreadRequest asks a terminal how many bytes it has that were not read:
// FIONREAD of <sys/filio.h>, _IOR('f', 127, int), which x/sys/unix does
// not define for darwin.
const unreadRequest = 0x4004667f
