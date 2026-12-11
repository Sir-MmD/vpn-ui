package backend

import "sync"

// bundleExtractMu serializes the relocatable bundle extractors. PPTP, L2TP,
// SSTP and IKEv2 reconciliation jobs all call these every few seconds, and two
// concurrent extractions of the same tree race on the atomic ".new" path
// (chmod on a file the other extractor already renamed away).
var bundleExtractMu sync.Mutex
