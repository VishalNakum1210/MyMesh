package core

import "slices"

const (
	CapPresence       = "presence"
	CapFilesList      = "files.list"
	CapFilesRead      = "files.read"
	CapFilesWrite     = "files.write"
	CapFilesOverwrite = "files.overwrite"
	CapActionsRun     = "actions.run"
	CapShell          = "shell"
	CapAuditRead      = "audit.read"
)

var knownCapabilities = map[string]struct{}{
	CapPresence:       {},
	CapFilesList:      {},
	CapFilesRead:      {},
	CapFilesWrite:     {},
	CapFilesOverwrite: {},
	CapActionsRun:     {},
	CapShell:          {},
	CapAuditRead:      {},
}

// Authorize enforces deny-by-default manifest permissions (Sec. 7, S4, S5).
// Unknown capabilities always return false.
// For file capabilities, rootAlias must be in the rule's RootAliases (unless listing roots with rootAlias == "").
func Authorize(m *Manifest, requesterID, targetID, capability, rootAlias string) bool {
	if m == nil || m.State != ManifestStateActive {
		return false
	}
	if _, ok := knownCapabilities[capability]; !ok {
		return false
	}

	var requesterRole string
	targetFound := false
	for _, d := range m.Devices {
		if d.ID == requesterID {
			requesterRole = d.Role
		}
		if d.ID == targetID {
			targetFound = true
		}
	}
	if requesterRole == "" || !targetFound {
		return false
	}

	// Default grants from Sec. 7:
	if capability == CapPresence {
		return true
	}
	if capability == CapAuditRead {
		return requesterRole == "admin"
	}

	for _, rule := range m.Permissions {
		if rule.Target != targetID {
			continue
		}
		if rule.Source != requesterID && rule.Source != "all-members" {
			continue
		}
		if !slices.Contains(rule.Capabilities, capability) {
			continue
		}
		if isFileCap(capability) && rootAlias != "" {
			if !slices.Contains(rule.RootAliases, rootAlias) {
				continue
			}
		}
		return true
	}
	return false
}

func isFileCap(cap string) bool {
	switch cap {
	case CapFilesList, CapFilesRead, CapFilesWrite, CapFilesOverwrite:
		return true
	default:
		return false
	}
}
