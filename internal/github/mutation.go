package github

const (
	windowsSystemSID           = "S-1-5-18"
	windowsAdministratorsSID   = "S-1-5-32-544"
	windowsTrustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

// isTrustedWindowsPrincipal returns true only for the current user and the fixed
// OS administrative/servicing principals (SYSTEM, Administrators, TrustedInstaller).
// Both owner checks and DACL mutation-ACE checks use the same principal set so
// directories under C:\Program Files inheriting TrustedInstaller FullControl
// (container-inherit from C:\Program Files while owned by Administrators) match
// the same trust policy as C:\Windows\System32.
func isTrustedWindowsPrincipal(sid, currentUserSID string) bool {
	if sid == "" {
		return false
	}
	return sid == currentUserSID || sid == windowsSystemSID || sid == windowsAdministratorsSID || sid == windowsTrustedInstallerSID
}

// Windows overlaps file write/append with directory add-file/add-subdirectory.
// Creation alone cannot replace an existing protected child; DELETE_CHILD can.
func pathMutationRights(directory bool) uint32 {
	const genericWrite = 0x40000000
	const genericAll = 0x10000000
	const deleteObject = 0x10000
	const writeDACL = 0x40000
	const writeOwner = 0x80000
	const writeData = 0x2
	const appendData = 0x4
	const deleteChild = 0x40
	const writeEA = 0x10
	const writeAttributes = 0x100
	mask := uint32(genericWrite | genericAll | deleteObject | writeDACL | writeOwner | writeEA | writeAttributes)
	if directory {
		return mask | deleteChild
	}
	return mask | writeData | appendData
}
