RustWard - portable package
===========================

This archive contains the RustWard executables, configuration templates and
documentation. It is meant for inspection and for transfer to offline
machines.

IMPORTANT
- A ZIP cannot install a Windows service. RustWard.exe alone shows the
  "service not connected" state and cannot observe or change anything.
- For a working installation use the MSI (RustWard-v<version>-x64-Setup.msi).
  The MSI registers the service, the Event Log source and the protected data
  folder with the correct permissions. Creating the service by hand skips
  those permissions and is not supported.
- The executables are NOT code-signed. Verify SHA256SUMS.txt.
- Installing or starting RustWard changes no Windows policy. Policy is
  changed only by a confirmed policy operation from the policy plan (elevated
  administrator, one Group Policy transaction, read back). See
  docs\V1.1.2-TEST-BUILD.md. TEST BUILD: not runtime-verified on Windows.

Contents
- RustWard.exe             desktop application
- service\                 Windows service and notifier executables
- config\                  manufacturer catalog and example policy
- docs\                    installation, administrator, policy, enforcement,
                           rollback and limitations documents
- BUILD-INFO.txt           source commit and build details

TURKCE
Bu arsiv yalnizca inceleme ve cevrimdisi tasima icindir. ZIP bir Windows
hizmeti kuramaz; RustWard.exe tek basina "hizmet bagli degil" durumunu
gosterir. Calisan bir kurulum icin MSI paketini kullanin. Dosyalar kod
imzali degildir; SHA256SUMS.txt ile dogrulayin. RustWard kuruldugunda veya
baslatildiginda hicbir Windows ilkesini degistirmez.
