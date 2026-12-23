# Wijzigingen ten opzichte van Sor3nt/Flipper-Zero-ESP32-Port

Basis: commit e6ec119 (14 nov 2026). Doelbord: LilyGO T-Embed CC1101.

## 23 dec 2026
- AES: echte AES-256-CBC in plaats van doorkopiëren (`furi_hal_crypto_aes.c`).
- Sleutels: afgeleid van de unieke chip-ID en het MAC-adres (voorheen alleen MAC).
- Scherm: 128x64 wordt precies 2x vergroot.

## Let op
- Bestanden die met de oude versie "versleuteld" zijn opgeslagen, zijn niet meer leesbaar als versleuteld bestand.
- De sleutels beschermen een losse SD-kaart, niet tegen iemand die het apparaat heeft.
- Het menu "Update Firmware" haalt de firmware van Sor3nt op en overschrijft deze fork.

## Nog niet getest op hardware
