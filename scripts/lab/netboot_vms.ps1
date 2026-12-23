<#
.SYNOPSIS
  Makes the netboot test's part of the Hyper-V lab on gaming-23: two machines with no system that boot from the
  network, and the build VM's NIC on their network. Manual 3.1.5.NEW-netboot-boot; design 1.10.4.49.

.DESCRIPTION
  Needs Hyper-V Administrators' rights, not an elevated PowerShell. Safe to run again: what exists is kept and
  reported. The machines sit on the private switch fabric-lab-vlan as VLAN 40, which nothing else in the lab uses,
  so the test's DHCP reaches only them. -Remove takes away exactly what this script makes, and nothing else.

.PARAMETER VmDir
  Where the machines' files go (default V:\Hyper-V\fabric-lab).
.PARAMETER Remove
  Remove the two machines and the build VM's NIC instead of making them.
#>
[CmdletBinding()]
param(
    [string]$VmDir = 'V:\Hyper-V\fabric-lab',
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
$Switch = 'fabric-lab-vlan'
$Vlan = 40
$Build = 'g23-vm-dev-1'
$Nic = 'netboot'
$Machines = @(
    @{ Name = 'g23-vm-pxe-g1'; Generation = 1; Mac = '028800330001' },
    @{ Name = 'g23-vm-pxe-g2'; Generation = 2; Mac = '028800340001' }
)

function Say($made, $what) { Write-Host ("  {0} {1}" -f ($(if ($made) { 'made' } else { 'kept' }), $what)) }

if ($Remove) {
    foreach ($m in $Machines) {
        $vm = Get-VM -Name $m.Name -ErrorAction SilentlyContinue
        if (-not $vm) { continue }
        if ($vm.State -ne 'Off') { Stop-VM -Name $m.Name -TurnOff -Force }
        Remove-VM -Name $m.Name -Force
        Write-Host "  removed $($m.Name)"
    }
    if (Get-VMNetworkAdapter -VMName $Build -Name $Nic -ErrorAction SilentlyContinue) {
        Remove-VMNetworkAdapter -VMName $Build -Name $Nic
        Write-Host "  removed NIC $Nic on $Build"
    }
    return
}

if (-not (Get-VMSwitch -Name $Switch -ErrorAction SilentlyContinue)) {
    throw "the private switch $Switch is missing: run scripts\lab\new_hyperv_lab.ps1 first (manual 3.1.5.2)"
}
if (-not (Get-VM -Name $Build -ErrorAction SilentlyContinue)) { throw "the build VM $Build is not made (manual 3.1.5.14)" }

if (Get-VMNetworkAdapter -VMName $Build -Name $Nic -ErrorAction SilentlyContinue) { Say $false "NIC $Nic on $Build" }
else {
    Add-VMNetworkAdapter -VMName $Build -Name $Nic -SwitchName $Switch -StaticMacAddress '028800050003' -DeviceNaming On
    Set-VMNetworkAdapterVlan -VMName $Build -VMNetworkAdapterName $Nic -Access -VlanId $Vlan
    Say $true "NIC $Nic on $Build ($Switch, VLAN $Vlan)"
}

foreach ($m in $Machines) {
    if (Get-VM -Name $m.Name -ErrorAction SilentlyContinue) { Say $false $m.Name; continue }
    New-VM -Name $m.Name -Generation $m.Generation -MemoryStartupBytes 1GB -NoVHD -Path $VmDir | Out-Null
    Set-VM -Name $m.Name -ProcessorCount 1 -StaticMemory -AutomaticStartAction Nothing -AutomaticStopAction TurnOff `
           -CheckpointType Disabled
    Get-VMNetworkAdapter -VMName $m.Name | Remove-VMNetworkAdapter
    if ($m.Generation -eq 1) {
        # a generation 1 machine boots from the network only through the legacy adapter
        Add-VMNetworkAdapter -VMName $m.Name -Name 'pxe' -SwitchName $Switch -StaticMacAddress $m.Mac -IsLegacy $true
        Set-VMBios -VMName $m.Name -StartupOrder @('LegacyNetworkAdapter', 'IDE', 'CD', 'Floppy')
    } else {
        Add-VMNetworkAdapter -VMName $m.Name -Name 'pxe' -SwitchName $Switch -StaticMacAddress $m.Mac
        # Debian's iPXE binary is not signed for Secure Boot
        Set-VMFirmware -VMName $m.Name -EnableSecureBoot Off `
                       -FirstBootDevice (Get-VMNetworkAdapter -VMName $m.Name -Name 'pxe')
    }
    Set-VMNetworkAdapterVlan -VMName $m.Name -VMNetworkAdapterName 'pxe' -Access -VlanId $Vlan
    Say $true "$($m.Name) (generation $($m.Generation), VLAN $Vlan, no disk)"
}
Write-Host 'Done. Next: tests/lab/netboot_boot.sh from Git Bash (manual 3.1.5, the netboot boot).'
