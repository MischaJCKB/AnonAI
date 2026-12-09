# SecMask

SecMask pseudonymizuje citlivé údaje v textech, logách a zdrojových kódech před jejich vložením do AI. Pomocí uložené session umožňuje původní hodnoty obnovit.

Vyžaduje Windows PowerShell 5.1, bez instalace dalších modulů.

## Spuštění

Otevřete nové okno Windows PowerShellu a spusťte:

```powershell
irm 'https://raw.githubusercontent.com/MischaJCKB/AnonAI/refs/heads/main/SecMask.ps1' | iex
```

Příkaz spouští kód přímo ze sítě a neověřuje podpis souboru. Anonymizace nemusí zachytit všechna citlivá data – před odesláním do AI výsledek zkontrolujte.
