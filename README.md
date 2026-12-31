# IDE 8086: guida all’installazione e all’uso

| IDE 8086 | Sviluppato da Roberto Musa | Con il supporto di |
| :-: | :-: | :-: |
| <img src="immagini/logo-ide-8086.png" alt="Logo di IDE 8086" height="120"> | <img src="immagini/logo-musa.png" alt="Logo di Roberto Musa" height="120"> | **Claude AI** |

IDE 8086, sviluppato da Roberto Musa in Python col supporto di Claude AI, serve a scrivere programmi in Assembly 8086, eseguirli e osservare istruzione per istruzione che cosa succede nella CPU in ambiente Linux - Ubuntu. Tutto avviene in un’unica finestra, senza DOSBox.

- [Installazione](#installazione)
- [Il primo programma](#il-primo-programma)
- [La finestra](#la-finestra)
- [Eseguire passo per passo](#eseguire-passo-per-passo)
  - [Leggere il riquadro CPU](#leggere-il-riquadro-cpu)
- [Errori e problemi frequenti](#errori-e-problemi-frequenti)
- [Tasti rapidi](#tasti-rapidi)
- [Servizi disponibili](#servizi-disponibili)
- [Componenti usati](#componenti-usati)

## Installazione

L’installazione si fa una sola volta per PC. Se l’IDE è già nel menu del computer, passa a “Il primo programma”.

**Che cosa serve**

- Un PC con Xubuntu o Ubuntu
- La connessione a Internet, solo durante l’installazione
- La password di un utente amministratore
- Il file [`installa_ide8086.sh`](installa_ide8086.sh), che trovi in questa pagina

**Come si fa**

1. Apri [`installa_ide8086.sh`](installa_ide8086.sh) e premi **Download raw file** (la freccia in alto a destra). Il file va nella cartella Scaricati.
2. Apri il Terminale con Ctrl+Alt+T.
3. Copia questo comando, incollalo nel Terminale con Ctrl+Maiusc+V e premi Invio:

```bash
sudo bash "$(ls -t "$(xdg-user-dir DOWNLOAD)"/installa_ide8086*.sh | head -1)"
```

4. Scrivi la password e premi Invio. Mentre la scrivi non compare nulla: è normale.
5. Aspetta la scritta `FATTO`, poi apri **IDE 8086** dal menu delle applicazioni.

**Aggiornare a una nuova versione:** chiudi l’IDE, scarica il nuovo file e ripeti gli stessi passi. I tuoi programmi non vengono toccati. La versione installata si legge nella scheda Crediti.

## Il primo programma

Il modo più rapido per cominciare è partire da un esempio già pronto.

1. Apri il menu **Esempi** e scegli **1. Ciao**.
2. Premi **Esegui (F5)**.
3. Leggi il risultato nello schermo nero in basso: `Ciao dalla 8086!`
4. Premi **Stop (Esc)** per tornare a modificare il codice.
5. Cambia il testo tra gli apici, lasciando il `$` finale, e premi di nuovo **F5**.

Per un programma tuo premi **Nuovo**: trovi lo schema con i segmenti già pronti. Scrivi le istruzioni dove c’è il commento `; scrivi qui le istruzioni` e salva con **Ctrl+S** in un file `.asm`.

Se il programma aspetta un tasto, fai clic sullo schermo nero e scrivi. Provalo con l’esempio 3, “Saluto infinito”: continua finché non rispondi `n`.

## La finestra

A sinistra ci sono il codice e lo schermo del programma, a destra lo stato della CPU e della memoria. I numeri della tabella corrispondono a quelli nell’immagine.

![La finestra di IDE 8086 con i riquadri numerati da 1 a 7](immagini/finestra-ide-8086.png)

*Figura 1. La finestra durante l’esecuzione passo per passo dell’esempio 2.*

| N. | Riquadro | Che cosa mostra |
| --- | --- | --- |
| 1 | Pulsanti | Esegui, Passo, Indietro, Pausa, Stop e la velocità di esecuzione |
| 2 | Codice | Il programma, una scheda per ogni file; in giallo la prossima istruzione |
| 3 | Schermo, Errori, Crediti | Quello che il programma stampa; gli errori da correggere |
| 4 | Registri | I valori in esadecimale; in rosso quelli appena cambiati |
| 5 | Flag | In verde i flag che valgono 1, con la legenda sotto |
| 6 | CPU | L’istruzione prelevata, i suoi byte e quelli già precaricati |
| 7 | Variabili, Stack, Memoria | I dati del programma, aggiornati a ogni passo |

Su uno schermo basso la legenda dei flag parte nascosta: si mostra dal menu **Vista**. Per ingrandire i caratteri, utile con il proiettore, premi **Ctrl** e **+**.

## Eseguire passo per passo

Con **Passo (F10)** il programma avanza di una sola istruzione alla volta: è il modo migliore per capire che cosa fa ogni riga. Un buon esercizio è l’esempio 2, “Somma con LOOP”.

1. Apri **Esempi**, poi **2. Somma con LOOP**.
2. Premi **F10** più volte. La riga gialla è la prossima istruzione, non quella appena eseguita.
3. Guarda AX e CX: a ogni giro AX cresce del valore di CX, poi CX cala di 1.
4. Se ti è sfuggito qualcosa, premi **Indietro (F9)** per annullare l’ultimo passo.
5. Premi **F5** per arrivare alla fine: la variabile `totale` vale `000F`, cioè 15.

**Fermarsi in un punto preciso:** fai clic sul numero di una riga per mettere un punto di arresto, poi premi F5. Per seguire l’esecuzione a occhio scegli invece una velocità più bassa, per esempio “1 al secondo”.

### Leggere il riquadro CPU

- **PC (Program Counter):** l’indirizzo della prossima istruzione. Nell’8086 è la coppia CS:IP.
- **IR (Instruction Register):** l’istruzione prelevata, in giallo.
- **OpCode:** il byte che dice quale operazione fare, in arancione. Per esempio `CD` è INT. I byte che seguono sono i suoi dati.
- **Coda:** i 6 byte successivi, in azzurro, che l’8086 precarica mentre lavora.

L’8086 non prevede i salti: precarica sempre i byte in sequenza. Quando il programma salta, quei byte vengono scartati e il riquadro lo segnala in rosso. La coda è semplificata: qui è sempre piena, nella CPU vera si riempie a poco a poco.

A programma terminato il riquadro CPU mostra i byte che si trovano dopo la fine del codice: non vanno considerati.

## Errori e problemi frequenti

Se il codice contiene un errore, la riga diventa rossa e la scheda **Errori** spiega in italiano che cosa non va. Fai clic sul messaggio per andare alla riga, correggi e premi di nuovo F5.

![Esempio di errore: LAE al posto di LEA, con la riga 17 in rosso e la spiegazione nella scheda Errori](immagini/errore-ide-8086.png)

*Figura 2. Un errore di ortografia alla riga 17, segnalato in rosso.*

| Messaggio o problema | Che cosa fare |
| --- | --- |
| Istruzione o parola non riconosciuta | Controlla l’ortografia, per esempio `LAE` al posto di `LEA` |
| Nome mai dichiarato | Dichiara la variabile o l’etichetta, oppure correggi il nome |
| Operandi di dimensione diversa | Usa registri della stessa dimensione: `AL` con `BL`, `AX` con `BX` |
| Manca END alla fine del programma | Aggiungi `END Inizio` come ultima riga |
| La stringa non termina con ‘$’ | Aggiungi `'$'` in fondo alla stringa |
| Il programma è uscito dal suo codice | Termina con `MOV AX, 4C00h` e `INT 21h` |
| Servizio non previsto da questo emulatore | Usa uno dei servizi elencati più sotto |
| Non riesco a modificare il codice | Il programma è ancora in esecuzione: premi **Stop (Esc)** |
| Il programma sembra bloccato | Forse aspetta un tasto: fai clic sullo schermo nero e scrivi |
| Il programma non finisce mai | Premi **Pausa (F8)** e procedi con F10 per trovare il ciclo infinito |

Se l’installazione si interrompe, controlla la connessione a Internet e rilancia lo stesso comando. Se non riesce ancora, segnala il problema nella scheda **Issues** di questa pagina, con le ultime righe del Terminale.

## Tasti rapidi

| Tasto | Azione |
| --- | --- |
| F5 | Esegue tutto il programma, o continua dopo una pausa |
| F10 | Esegue una sola istruzione |
| F9 | Annulla l’ultimo passo |
| F8 | Mette in pausa |
| Esc | Ferma il programma e torna alla modifica |
| Ctrl+N, Ctrl+O | Nuova scheda, apri file |
| Ctrl+S, Ctrl+W | Salva, chiudi scheda |
| Ctrl e +, Ctrl e - | Ingrandisce o rimpicciolisce il testo |

## Servizi disponibili

I servizi del DOS si chiamano con `INT 21h`, dopo aver messo il numero in AH.

| AH | Servizio |
| --- | --- |
| 01h | Legge un tasto e lo mostra; il codice finisce in AL |
| 02h | Stampa il carattere che si trova in DL |
| 08h | Legge un tasto senza mostrarlo |
| 09h | Stampa la stringa in DS:DX, terminata da `$` |
| 0Ah | Legge una riga nel buffer in DS:DX |
| 2Ah, 2Ch | Data, ora |
| 4Ch | Termina il programma |

Funzionano anche `INT 10h` per testo, cursore e colori, e `INT 16h` per la tastiera. Grafica, file su disco e altri dispositivi non sono disponibili.

La sintassi è quella di MASM, TASM ed emu8086. Si possono anche scrivere solo `ORG 100h` e le istruzioni, senza dichiarare i segmenti.

## Componenti usati

| Componente | A che cosa serve |
| --- | --- |
| [JWasm](https://github.com/Baron-von-Riedesel/JWasm) | Assembler con sintassi MASM |
| [Unicorn](https://github.com/unicorn-engine/unicorn) | Emulazione della CPU |
| [Capstone](https://github.com/capstone-engine/capstone) | Lettura del codice macchina |

I componenti vengono scaricati durante l’installazione e hanno ciascuno la propria licenza.

La guida è disponibile anche in Word: [Guida-IDE-8086.docx](docs/Guida-IDE-8086.docx).
