# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
1..20 | ForEach-Object {
    Start-Process -FilePath "$env:WINDIR\System32\cmd.exe" -ArgumentList "/c exit" -Wait
}