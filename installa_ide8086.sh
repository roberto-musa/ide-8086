#!/usr/bin/env bash
# Installa IDE 8086 (editor + assembler sintassi MASM + emulatore passo passo)
#   sudo bash installa_ide8086.sh
set -euo pipefail
[ "$(id -u)" -eq 0 ] || exec sudo bash "$0" "$@"
export DEBIAN_FRONTEND=noninteractive
A() { apt-get install -y -o DPkg::Lock::Timeout=600 "$@"; }
A python3-tk x11-xserver-utils fonts-dejavu-core git build-essential
if ! command -v jwasm >/dev/null; then
  t=$(mktemp -d /var/tmp/jwasm.XXXXXX); trap 'rm -rf "$t"' EXIT
  git clone -q --depth 1 https://github.com/Baron-von-Riedesel/JWasm.git "$t/jw"
  make -C "$t/jw" -f GccUnix.mak >"$t/log" 2>&1 || { tail -20 "$t/log"; exit 1; }
  install -m 755 "$(find "$t/jw/build" -name jwasm -type f | head -1)" /usr/local/bin/jwasm
fi
mkdir -p /opt/ide8086
PY=/usr/bin/python3
if ! A python3-unicorn python3-capstone || ! "$PY" -c 'import unicorn, capstone' 2>/dev/null; then
  A python3-venv
  python3 -m venv --system-site-packages /opt/ide8086/venv
  /opt/ide8086/venv/bin/pip install -q unicorn capstone
  PY=/opt/ide8086/venv/bin/python
fi
cat > /opt/ide8086/ide8086.py <<'FINE_IDE8086'
#!/usr/bin/env python3
"""IDE 8086 - editor, assembler (JWasm, sintassi MASM) ed emulatore passo passo."""
import collections, datetime, os, re, shutil, struct, subprocess, sys, tempfile, time, webbrowser
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_16, UC_HOOK_INTR, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_INSN
from unicorn import x86_const as X
try:
    import capstone
    DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_16)
    DIS.detail = True
except ImportError:
    DIS = None

REG = {n: getattr(X, "UC_X86_REG_" + n) for n in
       "AX BX CX DX SI DI BP SP CS DS SS ES IP".split()}
EFL = X.UC_X86_REG_EFLAGS
FLAG = [("CF", 0), ("ZF", 6), ("SF", 7), ("OF", 11), ("PF", 2), ("AF", 4), ("DF", 10), ("IF", 9)]
PSP, VIDEO = 0x0100, 0xB8000
CODA = 6      # byte della coda di precaricamento dell'8086


def nome_istr(x):
    """Nome 8086 dell'istruzione (la libreria usa anche nomi del 386)."""
    n = x.mnemonic.upper()
    return {"CWDE": "CBW", "CDQ": "CWD", "LCALL": "CALL FAR", "LJMP": "JMP FAR"}.get(n, n)


def disassembla(b, ip):
    """(lunghezza, testo) della prima istruzione in b; (0, "") se e' incompleta."""
    if DIS is None or not b:
        return 0, ""
    for x in DIS.disasm(b, ip, 1):
        o = re.sub(r"0x([0-9a-f]+)", lambda m: (m[1].upper() + "h") if m[1][0].isdigit() else "0" + m[1].upper() + "h", x.op_str)
        o = re.sub(r"\b(ptr|byte|word|dword|[abcd][xhl]|[sd]i|[sb]p|[cdes]s)\b", lambda m: m[1].upper(), o)
        return x.size, (nome_istr(x) + " " + o).strip()
    return 0, ""


COSA = dict(x.split("=", 1) for x in """MOV=copia un valore|PUSH=mette nello stack|POP=toglie dallo stack|XCHG=scambia due valori|XLAT=legge da una tabella
XLATB=legge da una tabella|LEA=calcola un indirizzo|LDS=carica DS e un registro|LES=carica ES e un registro|LAHF=copia i flag in AH|SAHF=copia AH nei flag|PUSHF=mette i flag nello stack
POPF=riprende i flag dallo stack|IN=legge da una porta|OUT=scrive su una porta|ADD=somma|ADC=somma con riporto|INC=aumenta di 1|SUB=sottrae|SBB=sottrae con prestito|DEC=diminuisce di 1
NEG=cambia segno|CMP=confronta: sottrae e tiene solo i flag|MUL=moltiplica senza segno|IMUL=moltiplica con segno|DIV=divide senza segno|IDIV=divide con segno|CBW=estende AL in AX
CWD=estende AX in DX:AX|DAA=aggiusta BCD dopo una somma|DAS=aggiusta BCD dopo una sottrazione|AAA=aggiusta ASCII dopo una somma|AAS=aggiusta ASCII dopo una sottrazione|AAM=aggiusta dopo MUL|AAD=prepara per DIV
NOT=inverte i bit|AND=AND bit a bit|OR=OR bit a bit|XOR=XOR bit a bit|TEST=AND che tiene solo i flag|SHL=sposta i bit a sinistra|SAL=sposta i bit a sinistra|SHR=sposta i bit a destra
SAR=sposta a destra tenendo il segno|ROL=ruota a sinistra|ROR=ruota a destra|RCL=ruota a sinistra con il carry|RCR=ruota a destra con il carry|CALL=chiama una procedura|RET=torna da una procedura
RETF=torna da una procedura lontana|IRET=torna da un interrupt|JMP=salta sempre|JE=salta se uguale (ZF=1)|JNE=salta se diverso (ZF=0)|JB=salta se minore, senza segno (CF=1)|JAE=salta se maggiore o uguale, senza segno
JBE=salta se minore o uguale, senza segno|JA=salta se maggiore, senza segno|JL=salta se minore, con segno|JGE=salta se maggiore o uguale, con segno|JLE=salta se minore o uguale, con segno|JG=salta se maggiore, con segno
JS=salta se negativo (SF=1)|JNS=salta se non negativo (SF=0)|JO=salta se c'è overflow|JNO=salta se non c'è overflow|JP=salta se parità pari|JNP=salta se parità dispari|JCXZ=salta se CX è zero
LOOP=toglie 1 a CX e salta se non è zero|LOOPE=come LOOP, ma solo se ZF=1|LOOPNE=come LOOP, ma solo se ZF=0|INT=chiama un servizio (interrupt)|INT3=punto di arresto|INTO=interrupt se c'è overflow
CLC=azzera il carry|STC=mette il carry a 1|CMC=inverte il carry|CLD=stringhe in avanti|STD=stringhe all'indietro|CLI=blocca gli interrupt|STI=abilita gli interrupt|HLT=ferma la CPU|NOP=non fa nulla
MOVSB=copia un byte da DS:SI a ES:DI|MOVSW=copia una word da DS:SI a ES:DI|STOSB=scrive AL in ES:DI|STOSW=scrive AX in ES:DI|LODSB=legge DS:SI in AL|LODSW=legge DS:SI in AX
CMPSB=confronta due byte in memoria|CMPSW=confronta due word in memoria|SCASB=cerca AL in memoria|SCASW=cerca AX in memoria""".replace("\n", "|").split("|"))
SERVIZI = {0x10: "servizi video del BIOS", 0x16: "tastiera del BIOS", 0x1A: "orologio del BIOS", 0x20: "fine programma DOS", 0x21: "servizi del DOS"}
PREFISSI = {0xF2: "REPNE: ripete finché diverso", 0xF3: "REP: ripete CX volte", 0xF0: "LOCK", 0x26: "usa il segmento ES", 0x2E: "usa il segmento CS", 0x36: "usa il segmento SS", 0x3E: "usa il segmento DS"}
CONDIVISI = {0x80, 0x81, 0x82, 0x83, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF}


def anatomia(b, ip):
    """Spiega i byte della prima istruzione: [(byte, significato), ...]; il primo opcode ha tipo 'op'."""
    if DIS is None:
        return []
    x = next(iter(DIS.disasm(b, ip, 1)), None)
    if x is None:
        return []
    g, i, out = x.bytes, 0, []
    while i < len(g) - 1 and g[i] in PREFISSI:
        out.append(("prefisso", g[i:i + 1], PREFISSI[g[i]])); i += 1
    op, nome = g[i], nome_istr(x).replace(" FAR", "").split()[-1]
    reg = ""
    if 0xB0 <= op <= 0xBF: reg = "AL CL DL BL AH CH DH BH AX CX DX BX SP BP SI DI".split()[op - 0xB0]
    elif 0x40 <= op <= 0x5F: reg = "AX CX DX BX SP BP SI DI".split()[op & 7]
    out.append(("op", g[i:i + 1], f"{nome}{' ' + reg if reg else ''}: {COSA.get(nome, 'istruzione')}"))
    i += 1
    if op in (0xD4, 0xD5):   # AAM e AAD: il secondo byte e' la base 10
        return out + [("dato", g[i:], "base di numerazione")]
    try: modrm, dp, dd, ip_, id_ = x.modrm_offset, x.disp_offset, x.disp_size, x.imm_offset, x.imm_size
    except AttributeError: modrm = dp = dd = ip_ = id_ = 0
    salto = nome.startswith("J") or nome.startswith("LOOP") or nome == "CALL"
    while i < len(g):
        if modrm and i == modrm:
            t = "ModR/M: indica gli operandi" + (" e quale operazione" if op in CONDIVISI else "")
            out.append(("dato", g[i:i + 1], t)); i += 1
            continue
        k = dd if dp and i == dp and dd else id_ if ip_ and i == ip_ and id_ else len(g) - i
        k = min(max(k, 1), len(g) - i)
        q = g[i:i + k]; v = int.from_bytes(q, "little")
        h = f"{v:0{2*k}X}h"
        if op == 0xCD: t = "numero " + h + (f", {SERVIZI[v]}" if v in SERVIZI else "")
        elif op in (0x9A, 0xEA): t = "indirizzo di arrivo (offset e segmento)"
        elif salto and op not in CONDIVISI:
            d = int.from_bytes(q, "little", signed=True)
            t = f"distanza del salto: {abs(d)} byte {'indietro' if d < 0 else 'avanti'}"
        elif dp and i == dp or 0xA0 <= op <= 0xA3: t = f"indirizzo o spostamento {h}"
        elif op in (0xE4, 0xE5, 0xE6, 0xE7): t = f"numero della porta {h}"
        else: t = f"valore {h} ({v}" + (f", '{chr(v)}'" if k == 1 and 32 < v < 127 else "") + ")" + (", byte basso per primo" if k == 2 else "")
        out.append(("dato", q, t)); i += k
    return out




# ============================================================ ASSEMBLER
class Programma:
    def __init__(s):
        s.binario, s.com, s.errori = b"", False, []
        s.righe, s.indirizzi, s.variabili = {}, {}, []


SPIEGA = [
    (r"Syntax error", "Istruzione o parola non riconosciuta: controlla l'ortografia"),
    (r"Symbol not defined|undefined symbol", "Nome mai dichiarato: manca un'etichetta o una variabile, o è scritta diversamente"),
    (r"Symbol (already defined|redefinition)|redefinition", "Nome già usato: due etichette o variabili non possono chiamarsi uguale"),
    (r"must be the same size|different size", "Operandi di dimensione diversa: non puoi mescolare 8 bit (AL) e 16 bit (AX)"),
    (r"Invalid instruction operand|Invalid operand", "Combinazione di operandi non ammessa (es. memoria con memoria, o valore diretto in DS)"),
    (r"out of range", "Salto troppo lontano: i salti condizionati arrivano a circa 127 byte. Usa un JMP intermedio"),
    (r"current CPU mode", "Istruzione o registro che non esiste nell'8086"),
    (r"Must be in segment block", "L'istruzione è fuori da un segmento: controlla SEGMENT ed ENDS"),
    (r"(Block nesting|Unmatched)", "SEGMENT/ENDS, PROC/ENDP o MACRO/ENDM non accoppiati correttamente"),
    (r"must have a size|specify size|size is not specified", "Specifica la dimensione: BYTE PTR oppure WORD PTR"),
    (r"too large|exceeds|out of bounds", "Valore troppo grande per lo spazio disponibile"),
    (r"END directive|Missing END|end of file", "Manca END alla fine del programma"),
]


def spiega(m):
    for p, t in SPIEGA:
        if re.search(p, m, re.I):
            return t
    return ""


def assembla(testo):
    P = Programma()
    senza = re.sub(r";.*", "", testo)
    ha_seg = re.search(r"^\s*\w+\s+SEGMENT\b|^\s*\.(MODEL|CODE)\b", senza, re.I | re.M)
    prima, dopo = [], []
    righe = testo.split("\n")
    if not ha_seg:   # stile semplice: solo istruzioni
        prima = ["CODICE_ SEGMENT", "ASSUME CS:CODICE_,DS:CODICE_,ES:CODICE_,SS:CODICE_"]
        if not re.search(r"^\s*ORG\b", senza, re.I | re.M):
            prima.append("ORG 100h")
        righe = [";" + r if re.match(r"\s*END\b", r, re.I) else r for r in righe]
        dopo = ["CODICE_ ENDS", "END"]
    P.com = (not ha_seg or bool(re.search(r"^\s*ORG\s+(100h|256)\b", senza, re.I | re.M))
             or bool(re.search(r"^\s*\.MODEL\s+TINY", senza, re.I | re.M)))
    if re.search(r"SEGMENT\b.*\bSTACK\b|^\s*\.STACK", senza, re.I | re.M):
        P.com = False
    k = len(prima)
    with tempfile.TemporaryDirectory() as d:
        a, o, l = (os.path.join(d, x) for x in ("p.asm", "p.out", "p.lst"))
        with open(a, "w", encoding="cp437", errors="replace", newline="\r\n") as f:
            f.write("\n".join(prima + righe + dopo) + "\n")
        try:
            r = subprocess.run(["jwasm", "-nologo", "-bin" if P.com else "-mz", "-Fl=" + l, "-Fo" + o, a],
                               capture_output=True, text=True, errors="replace", timeout=20, cwd=d)
        except FileNotFoundError:
            P.errori.append((0, "Non trovo jwasm: rilancia l'installazione", "")); return P
        except subprocess.TimeoutExpired:
            P.errori.append((0, "Compilazione bloccata: probabile macro che si richiama all'infinito", "")); return P
        for x in (r.stdout + r.stderr).splitlines():
            m = re.match(r".*?\((\d+)\)\s*:\s*(?:Fatal )?Error\s+\w+:\s*(.*)", x, re.I)
            if m:
                n = min(max(int(m[1]) - k, 1), len(righe))
                P.errori.append((n, m[2], spiega(m[2])))
            elif re.search(r"\berror\b\s+\w+:", x, re.I):
                P.errori.append((0, x.strip(), spiega(x)))
        if P.errori or not os.path.exists(o):
            if not P.errori:
                P.errori.append((0, (r.stdout + r.stderr).strip() or "Compilazione non riuscita", ""))
            return P
        P.binario = open(o, "rb").read()
        lst = open(l, encoding="cp437", errors="replace").read().splitlines() if os.path.exists(l) else []
    leggi_listato(P, lst, [x.encode('cp437', 'replace').decode('cp437').rstrip() for x in prima + righe + dopo], k, len(righe))
    return P


def leggi_listato(P, lst, sorg, k, nrighe):
    basi = {}
    try:
        i = next(j for j, x in enumerate(lst) if x.startswith("Binary Map"))
        for x in lst[i + 4:]:
            if x.startswith("---"):
                break
            m = re.match(r"(\S+)\s+[0-9A-F]+\s+([0-9A-F]+)\s+[0-9A-F]+\s+[0-9A-F]+\s*$", x)
            if m and m[1] != "<header>":
                basi.setdefault(m[1].upper(), int(m[2], 16))
    except StopIteration:
        pass
    inizio = PSP * 16 if P.com else (PSP + 0x10) * 16

    def fisico(seg, off):
        return inizio + off if P.com else inizio + basi.get(seg.upper(), 0) + off
    seg, n = "", 0
    for x in lst[2:]:
        segno = x[28:32].strip()
        if not (segno.isdigit() and x[:4].strip()) and not segno.isdigit():
            # le righe vuote delle macro non hanno segno: ci si riallinea sul testo
            if not x[32:].strip():
                continue
            try:
                n = sorg.index(x[32:].rstrip(), n) + 1
            except ValueError:
                break
            t = re.sub(r";.*", "", x[32:]).strip()
            m = re.match(r"(\w+)\s+SEGMENT\b", t, re.I)
            if m:
                seg = m[1]; continue
            m = re.match(r"\.(CODE|DATA\?|DATA|CONST|STACK)\b", t, re.I)
            if m:
                seg = {"CODE": "_TEXT", "DATA": "_DATA", "DATA?": "_BSS", "CONST": "CONST", "STACK": "STACK"}[m[1].upper()]
                continue
        if re.match(r"[0-9A-F]{4} [0-9A-F]{2}", x) and 1 <= n - k <= nrighe:
            t = re.sub(r";.*", "", x[32:])
            if re.search(r"(^|\s)(DB|DW|DD|DQ|DT|BYTE|WORD|DWORD)\s", t, re.I) and not re.search(r"\bPTR\b", t, re.I):
                continue
            a = fisico(seg, int(x[:4], 16))
            P.righe.setdefault(a, n - k)
            P.indirizzi.setdefault(n - k, a)
    dentro = False
    for x in lst:
        if x.startswith("Symbols:"):
            dentro = True
        m = dentro and re.match(r"(\S+)[ .]+\s(Byte|Word|DWord|SByte|SWord)(?:\[(\d+)\])?\s+([0-9A-F]+)h\s+(\S+)", x)
        if m and not m[1].startswith("@"):
            dim = {"byte": 1, "sbyte": 1, "word": 2, "sword": 2, "dword": 4}[m[2].lower()]
            P.variabili.append((m[1], dim, int(m[3] or 1), fisico(m[5], int(m[4], 16))))
    P.variabili.sort(key=lambda v: v[3])


# ============================================================ EMULATORE
class Macchina:
    def __init__(s, P):
        s.uc = u = Uc(UC_ARCH_X86, UC_MODE_16)
        u.mem_map(0, 0x110000)
        s.stato, s.messaggio = "pronto", ""
        s.tasti, s.linea = collections.deque(), bytearray()
        s.riga = s.col = 0
        s.attr = 7
        s.eccezione = None
        s.giornale, s.corrente = collections.deque(maxlen=2000), None
        s.pulisci()
        u.mem_write(PSP * 16, b"\xcd\x20")
        u.mem_write(PSP * 16 + 0x80, b"\x00\x0d")
        if P.com:
            u.mem_write(PSP * 16 + 0x100, P.binario)
            s.limite = PSP * 16 + 0x100 + len(P.binario)
            cs = ss = PSP
            ip, sp = 0x100, 0xFFFE
        else:
            h = struct.unpack_from("<14H", P.binario)
            car = PSP + 0x10
            base = car * 16
            corpo = P.binario[h[4] * 16:]
            u.mem_write(base, corpo)
            s.limite = base + len(corpo)
            for i in range(h[3]):
                o, g = struct.unpack_from("<HH", P.binario, h[12] + 4 * i)
                a = base + g * 16 + o
                v, = struct.unpack("<H", u.mem_read(a, 2))
                u.mem_write(a, struct.pack("<H", (v + car) & 0xFFFF))
            ss, sp, ip, cs = car + h[7], h[8], h[10], car + h[11]
        for r, v in (("DS", PSP), ("ES", PSP), ("SS", ss), ("SP", sp), ("CS", cs), ("IP", ip)):
            u.reg_write(REG[r], v & 0xFFFF)
        for r in "AX BX CX DX SI DI BP".split():
            u.reg_write(REG[r], 0)
        u.reg_write(EFL, 0x202)
        s.resta, s.fermo, s.avvio, s.rep, s.arresti, s.ultima = 0, None, -1, False, (), None
        u.hook_add(UC_HOOK_INTR, s._intr)
        u.hook_add(UC_HOOK_CODE, s._codice)
        u.hook_add(UC_HOOK_MEM_WRITE, s._scrive)
        u.hook_add(UC_HOOK_INSN, lambda *a: 0, None, 1, 0, X.UC_X86_INS_IN)
        u.hook_add(UC_HOOK_INSN, lambda *a: None, None, 1, 0, X.UC_X86_INS_OUT)

    # --- accesso
    def __getitem__(s, r): return s.uc.reg_read(REG[r]) & 0xFFFF
    def __setitem__(s, r, v): s.uc.reg_write(REG[r], v & 0xFFFF)
    @property
    def ah(s): return s["AX"] >> 8
    @property
    def al(s): return s["AX"] & 255
    def metti_al(s, v): s["AX"] = s["AX"] & 0xFF00 | v & 255
    @property
    def pc(s): return s["CS"] * 16 + s["IP"]
    def leggi(s, a, n): return bytes(s.uc.mem_read(a & 0xFFFFF, n))
    def scrivi(s, a, b):
        a &= 0xFFFFF
        if s.corrente is not None:
            s.corrente["mem"].append((a, s.leggi(a, len(b))))
        s.uc.mem_write(a, bytes(b))
    def flag(s, bit, v):
        f = s.uc.reg_read(EFL)
        s.uc.reg_write(EFL, f | 1 << bit if v else f & ~(1 << bit))

    def _scrive(s, uc, tipo, a, n, v, d):
        if s.corrente is not None:
            s.corrente["mem"].append((a, bytes(uc.mem_read(a, n))))

    def _codice(s, uc, a, n, d):
        # contiamo qui le istruzioni: l'IP restituito da 'count' non è affidabile a 16 bit
        if s.fermo is not None:
            return
        if a == s.avvio and s.rep:
            return
        if a >= s.limite or a < PSP * 16:
            s.fermo, s.fuori = a, True
            return uc.emu_stop()
        if s.resta <= 0 or (a in s.arresti and not s.prima):
            s.fermo = a
            return uc.emu_stop()   # questa istruzione non viene eseguita
        s.resta -= 1
        s.prima = False
        s.ultima = (a, n)

    def _intr(s, uc, n, d):
        s.eccezione = n
        uc.emu_stop()

    # --- schermo
    def pulisci(s):
        s.scrivi(VIDEO, b" \x07" * 2000)
        s.riga = s.col = 0

    def scorri(s):
        b = s.leggi(VIDEO + 160, 3840)
        s.scrivi(VIDEO, b + b" \x07" * 80)

    def stampa(s, c, attr=None):
        if c == 13: s.col = 0
        elif c == 10: s.riga += 1
        elif c == 8: s.col = max(0, s.col - 1)
        elif c == 7: pass
        elif c == 9:
            for _ in range(8 - s.col % 8): s.stampa(32)
        else:
            a = VIDEO + (s.riga * 80 + s.col) * 2
            s.scrivi(a, bytes([c]) + (bytes([attr]) if attr is not None else b""))
            s.col += 1
            if s.col == 80: s.col, s.riga = 0, s.riga + 1
        while s.riga > 24:
            s.scorri(); s.riga -= 1

    # --- esecuzione
    def _aspetta(s):
        s["IP"] = s["IP"] - 2
        s.stato = "attesa"

    def _fine(s, codice=0):
        s.stato, s.messaggio = "finito", f"Programma terminato (codice {codice})"

    def _errore(s, m):
        s.stato, s.messaggio = "errore", m

    def _vettore(s, n):
        o, g = struct.unpack("<HH", s.leggi(n * 4, 4))
        if not (o or g):
            return False
        sp = s["SP"]
        for v in (s.uc.reg_read(EFL) & 0xFFFF, s["CS"], s["IP"]):
            sp = (sp - 2) & 0xFFFF
            s.scrivi(s["SS"] * 16 + sp, struct.pack("<H", v))
        s["SP"] = sp
        s.flag(9, 0); s.flag(8, 0)
        s["CS"], s["IP"] = g, o
        return True

    def _tasto(s):
        return s.tasti.popleft() if s.tasti else None

    def esegui(s, quante=1, registra=False):
        """Esegue fino a 'quante' istruzioni; si ferma prima se serve."""
        if s.stato in ("finito", "errore"):
            return
        if s.stato == "attesa":
            if not s.tasti:
                return
            s.stato = "pronto"
        if registra:
            s.corrente = {"reg": {r: s[r] for r in REG}, "fl": s.uc.reg_read(EFL), "mem": [],
                          "cur": (s.riga, s.col), "tasti": list(s.tasti), "linea": bytes(s.linea), "ultima": s.ultima}
        else:
            s.giornale.clear()
        try:
            cs, ip = s["CS"], s["IP"]
            b = s.leggi(cs * 16 + ip, 2)
            if b[0] == 0xF4:
                s["IP"] = ip + 1
                return s._fine()
            s.eccezione = None
            try:
                s.resta, s.fermo, s.avvio, s.prima, s.fuori = quante, None, cs * 16 + ip, True, False
                s.rep = b[0] in (0xF2, 0xF3)
                if s.rep: s.resta -= 1
                s.uc.emu_start(cs * 16 + ip, 0xFFFFFFF)
                if s.fermo is not None and s.eccezione is None:
                    s["IP"] = s.fermo - s["CS"] * 16
            except UcError as e:
                return s._errore(f"Istruzione non valida o memoria inesistente a CS:IP = {s['CS']:04X}:{s['IP']:04X} ({e})")
            if s.fuori:
                return s._errore("Il programma è uscito dal suo codice: manca la fine (MOV AX,4C00h e INT 21h) o un salto è sbagliato")
            if s.eccezione is None:
                if s.fermo is None and s.leggi(s.pc - 1, 1) == b"\xf4":
                    s._fine()
                return
            n = s.eccezione
            p = s.leggi(s.pc - 2, 2) if s["IP"] >= 2 else b""
            if p[:1] == b"\xcd" and p[1] == n:
                if not s._vettore(n):
                    s.servizio(n)
            elif n == 3 and s.leggi(s.pc - 1, 1) == b"\xcc":
                if not s._vettore(3): s.stato, s.messaggio = "pausa", "INT 3: punto di arresto"
            elif n == 0:
                if not s._vettore(0): s._errore("Divisione per zero, o risultato troppo grande per il registro")
            elif n == 6:
                s._errore(f"Istruzione non valida a CS:IP = {s['CS']:04X}:{s['IP']:04X}. Manca forse l'uscita (INT 21h, AH=4Ch)?")
            elif not s._vettore(n):
                s._errore(f"Eccezione {n} del processore")
        finally:
            if s.corrente is not None:
                s.giornale.append(s.corrente)
                s.corrente = None

    def indietro(s):
        if not s.giornale:
            return False
        g = s.giornale.pop()
        for a, b in reversed(g["mem"]):
            s.uc.mem_write(a, b)
        for r, v in g["reg"].items():
            s[r] = v
        s.uc.reg_write(EFL, g["fl"])
        s.riga, s.col = g["cur"]
        s.ultima = g["ultima"]
        s.tasti, s.linea = collections.deque(g["tasti"]), bytearray(g["linea"])
        s.stato, s.messaggio = "pronto", ""
        return True

    def coda(s):
        """Descrive IR, coda di precaricamento e ultimo eventuale svuotamento."""
        pc, ip = s.pc, s["IP"]
        b = s.leggi(pc, 16)
        n, testo = disassembla(b, ip)
        n = n or 1
        dentro, k = [], n
        while k < n + CODA:
            l, t = disassembla(b[k:], ip + k)
            if not l: break
            pf = 0
            while pf < l - 1 and b[k + pf] in PREFISSI: pf += 1
            dentro.append((t, k + l <= n + CODA, b[k + pf]))
            k += l
        persi, motivo = b"", ""
        if s.ultima and s.stato != "attesa":
            a, m = s.ultima
            op = s.leggi(a, 1)[0]
            if op == 0xCD: motivo = "int"
            elif pc != a + m: motivo = "salto"
            if motivo: persi = s.leggi(a + m, CODA)
        return {"b": b, "n": n, "testo": testo or "?", "parti": anatomia(b, ip), "dentro": dentro, "motivo": motivo, "persi": persi,
                "salto": bool(re.match(r"J|LOOP|CALL|RET|IRET|INT", testo))}

    # --- servizi DOS e BIOS
    def _riga_input(s, massimo):
        """True quando la riga è completa."""
        while s.tasti:
            c = s.tasti.popleft()[0]
            if c == 13:
                return True
            if c == 8:
                if s.linea:
                    s.linea.pop()
                    for x in (8, 32, 8): s.stampa(x)
            elif c and len(s.linea) < massimo:
                s.linea.append(c); s.stampa(c)
        return False

    def servizio(s, n):
        ah, dl = s.ah, s["DX"] & 255
        dsdx = s["DS"] * 16 + s["DX"]
        if n == 0x20:
            return s._fine()
        if n == 0x21:
            if ah in (1, 7, 8):
                t = s._tasto()
                if t is None: return s._aspetta()
                s.metti_al(t[0])
                if t[0] == 0: s.tasti.appendleft((t[1], 0))
                elif ah == 1: s.stampa(t[0])
            elif ah == 2: s.stampa(dl); s.metti_al(dl)
            elif ah == 6:
                if dl != 0xFF: s.stampa(dl); s.metti_al(dl)
                else:
                    t = s._tasto()
                    s.flag(6, t is None); s.metti_al(t[0] if t else 0)
            elif ah == 9:
                for i in range(65536):
                    c = s.leggi(s["DS"] * 16 + ((s["DX"] + i) & 0xFFFF), 1)[0]
                    if c == 36: break
                    s.stampa(c)
                    if i > 4000: return s._errore("INT 21h/09h: la stringa non termina con '$'")
                s.metti_al(36)
            elif ah == 0x0A:
                m = s.leggi(dsdx, 1)[0]
                if m == 0: return
                if not s._riga_input(m - 1): return s._aspetta()
                s.scrivi(dsdx + 1, bytes([len(s.linea)]) + bytes(s.linea) + b"\r")
                s.linea.clear(); s.stampa(13)
            elif ah == 0x0B: s.metti_al(255 if s.tasti else 0)
            elif ah == 0x0C:
                f = s.al
                s.tasti.clear()
                if f in (1, 6, 7, 8, 10): s["AX"] = f << 8 | f; s.servizio(0x21)
            elif ah == 0x25: s.scrivi(s.al * 4, struct.pack("<HH", s["DX"], s["DS"]))
            elif ah == 0x35: s["BX"], s["ES"] = struct.unpack("<HH", s.leggi(s.al * 4, 4))
            elif ah == 0x2A:
                d = datetime.date.today()
                s["CX"], s["DX"] = d.year, d.month << 8 | d.day; s.metti_al(d.isoweekday() % 7)
            elif ah == 0x2C:
                d = datetime.datetime.now()
                s["CX"], s["DX"] = d.hour << 8 | d.minute, d.second << 8 | d.microsecond // 10000
            elif ah == 0x30: s["AX"] = 5
            elif ah == 0x3F and s["BX"] == 0:
                if not s._riga_input(127): return s._aspetta()
                b = (bytes(s.linea) + b"\r\n")[:s["CX"]]
                s.linea.clear(); s.stampa(13); s.stampa(10)
                s.scrivi(dsdx, b); s["AX"] = len(b); s.flag(0, 0)
            elif ah == 0x40 and s["BX"] in (1, 2):
                for c in s.leggi(dsdx, s["CX"]): s.stampa(c)
                s["AX"] = s["CX"]; s.flag(0, 0)
            elif ah in (0x4C, 0): s._fine(s.al if ah else 0)
            else: s._errore(f"INT 21h con AH={ah:02X}h: servizio non previsto da questo emulatore")
        elif n == 0x10:
            bl = s["BX"] & 255
            if ah == 0: s.pulisci()
            elif ah == 1: pass
            elif ah == 2: s.riga, s.col = min(s["DX"] >> 8, 24), min(dl, 79)
            elif ah == 3: s["DX"], s["CX"] = s.riga << 8 | s.col, 0x0607
            elif ah in (6, 7):
                r1, c1, r2, c2 = s["CX"] >> 8, s["CX"] & 255, min(s["DX"] >> 8, 24), min(dl, 79)
                k = s.al or 25
                att, larg = s["BX"] >> 8, max(c2 - c1 + 1, 0)
                R = [s.leggi(VIDEO + (r * 80 + c1) * 2, larg * 2) for r in range(r1, r2 + 1)]
                v = [bytes([32, att]) * larg] * min(k, len(R))
                R = R[k:] + v if ah == 6 else v + R[:max(len(R) - k, 0)]
                for i, b in enumerate(R): s.scrivi(VIDEO + ((r1 + i) * 80 + c1) * 2, b)
            elif ah == 8: s["AX"] = struct.unpack("<H", s.leggi(VIDEO + (s.riga * 80 + s.col) * 2, 2))[0]
            elif ah in (9, 0x0A):
                for i in range(min(s["CX"], 2000 - s.riga * 80 - s.col)):
                    s.scrivi(VIDEO + (s.riga * 80 + s.col + i) * 2, bytes([s.al, bl]) if ah == 9 else bytes([s.al]))
            elif ah == 0x0E: s.stampa(s.al)
            elif ah == 0x0F: s["AX"] = 80 << 8 | 3; s["BX"] = bl
            else: s._errore(f"INT 10h con AH={ah:02X}h: servizio non previsto (la grafica non è supportata)")
        elif n == 0x16:
            if ah in (0, 0x10):
                t = s._tasto()
                if t is None: return s._aspetta()
                s["AX"] = t[1] << 8 | t[0]
            elif ah in (1, 0x11):
                s.flag(6, not s.tasti)
                if s.tasti: s["AX"] = s.tasti[0][1] << 8 | s.tasti[0][0]
            elif ah == 2: s.metti_al(0)
            else: s._errore(f"INT 16h con AH={ah:02X}h: servizio non previsto")
        elif n == 0x1A and ah == 0:
            t = datetime.datetime.now()
            k = int((t.hour * 3600 + t.minute * 60 + t.second + t.microsecond / 1e6) * 18.2065)
            s["CX"], s["DX"], s["AX"] = k >> 16, k, 0
        elif n == 0x15 and ah == 0x86: s.flag(0, 0)
        else:
            s._errore(f"INT {n:02X}h: interrupt non previsto da questo emulatore")


ESEMPI = {
"1. Ciao": """; Stampa una stringa sullo schermo

Dati SEGMENT
    saluto DB 'Ciao dalla 8086!', 13, 10, '$'   ; il $ segna la fine
Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila
Inizio:
    MOV AX, Dati        ; DS deve puntare al segmento dati
    MOV DS, AX

    LEA DX, saluto      ; indirizzo della stringa
    MOV AH, 09h         ; servizio: stampa stringa
    INT 21h

    MOV AX, 4C00h       ; fine programma
    INT 21h
Codice ENDS
END Inizio
""",
"2. Somma con LOOP": """; Somma i numeri da 1 a 5 (risultato 15 = 0Fh in totale)
; Prova con PASSO e guarda AX, CX e la variabile totale

Dati SEGMENT
    totale DW 0
Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila
Inizio:
    MOV AX, Dati
    MOV DS, AX

    MOV AX, 0           ; accumulatore
    MOV CX, 5           ; contatore del ciclo
Ciclo:
    ADD AX, CX          ; AX = AX + CX
    LOOP Ciclo          ; CX = CX - 1, ripete se CX non è zero

    MOV totale, AX

    MOV AX, 4C00h
    INT 21h
Codice ENDS
END Inizio
""",
"3. Saluto infinito (macro e tastiera)": """; Ripete il saluto finché non si risponde n

NuovaRiga MACRO
    MOV DL, 13
    MOV AH, 02h
    INT 21h
    MOV DL, 10
    MOV AH, 02h
    INT 21h
ENDM

Dati SEGMENT
    domanda DB 'ciao (s/n) ', '$'
Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila
Inizio:
    MOV AX, Dati
    MOV DS, AX
Saluto:
    LEA DX, domanda
    MOV AH, 09h
    INT 21h
    MOV AH, 01h         ; aspetta un tasto, che finisce in AL
    INT 21h
    OR AL, 20h          ; trasforma in minuscola
    MOV BL, AL          ; NuovaRiga modifica AL: lo salviamo in BL
    NuovaRiga
    CMP BL, 'n'
    JNE Saluto          ; se diverso da n, ricomincia

    MOV AX, 4C00h
    INT 21h
Codice ENDS
END Inizio
""",
"4. Massimo di un vettore": """; Cerca il valore più grande di un vettore

Dati SEGMENT
    vettore DB 12, 45, 7, 89, 23
    quanti  EQU 5
    massimo DB ?
Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila
Inizio:
    MOV AX, Dati
    MOV DS, AX

    MOV SI, 0           ; indice
    MOV AL, vettore[SI] ; il primo è il massimo provvisorio
    MOV CX, quanti
Ciclo:
    CMP vettore[SI], AL
    JBE Avanti          ; non è più grande: passa oltre
    MOV AL, vettore[SI]
Avanti:
    INC SI
    LOOP Ciclo
    MOV massimo, AL     ; deve valere 89

    MOV AX, 4C00h
    INT 21h
Codice ENDS
END Inizio
""",
"5. Procedura e stack": """; CALL salva l'indirizzo di ritorno nello stack, RET lo riprende
; Prova con PASSO e osserva SP e il riquadro Stack

Dati SEGMENT
    risultato DW ?
Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila

Doppio PROC             ; raddoppia AX senza rovinare BX
    PUSH BX
    MOV BX, AX
    ADD AX, BX
    POP BX
    RET
Doppio ENDP

Inizio:
    MOV AX, Dati
    MOV DS, AX

    MOV BX, 1234h
    MOV AX, 21
    CALL Doppio
    MOV risultato, AX   ; deve valere 42

    MOV AX, 4C00h
    INT 21h
Codice ENDS
END Inizio
""",
}
NUOVO = """; Titolo del programma

Dati SEGMENT

Dati ENDS

Pila SEGMENT STACK
    DW 100 DUP (?)
Pila ENDS

Codice SEGMENT
    ASSUME CS:Codice, DS:Dati, SS:Pila
Inizio:
    MOV AX, Dati
    MOV DS, AX

    ; scrivi qui le istruzioni

    MOV AX, 4C00h       ; fine programma
    INT 21h
Codice ENDS
END Inizio
"""
GUIDA = """COME SI USA

F5  Esegui     compila e avvia tutto il programma
F10 Passo      una sola istruzione alla volta
F9  Indietro   annulla l'ultimo passo
F8  Pausa      ferma il programma senza chiuderlo
Esc Stop       chiude l'esecuzione

- La riga gialla è la PROSSIMA istruzione che verrà eseguita.
- In rosso compaiono i valori appena cambiati.
- Clic sul numero di riga: mette un punto di arresto.
- Se il programma aspetta un tasto, clicca sullo schermo nero e scrivi.
- "Velocità" rallenta l'esecuzione, per seguirla a occhio.

Ctrl+N, Ctrl+O  nuova scheda, apri file (ognuno nella sua scheda)
Ctrl+W          chiude la scheda (anche con la x o il tasto centrale)
Ogni scheda ha la sua esecuzione: cambiando scheda il programma va in pausa.

Dal menu Vista puoi nascondere la legenda dei flag e il riquadro CPU:
sugli schermi bassi la legenda parte nascosta.

RIQUADRO CPU

PC  Program Counter: nell'8086 è la coppia CS:IP. Indica dove si trova
    in memoria la prossima istruzione.
IR  Instruction Register: contiene l'istruzione prelevata da eseguire.
OpCode  il byte che dice alla CPU quale operazione fare (CD = INT).
    Gli altri byte sono i suoi dati: valori, indirizzi, distanza di un
    salto, oppure il byte ModR/M, che indica gli operandi.
    La stessa istruzione può avere OpCode diversi: B8 è MOV AX,valore
    e 8E è MOV verso un registro di segmento.
Coda  mentre un'istruzione viene eseguita, l'8086 precarica i 6 byte che
    seguono. Non prevede i salti: prende sempre i byte in sequenza. Se si
    salta, quei byte non servono più: la coda si svuota e si ricarica.
    I processori moderni, invece, provano a indovinare dove si salterà
    (branch prediction).
La coda è semplificata: qui è sempre piena, nella CPU vera si riempie
a poco a poco, quando il bus è libero.

SERVIZI DISPONIBILI (INT 21h, numero in AH)

01h  legge un tasto e lo mostra (risultato in AL)
02h  stampa il carattere in DL
08h  legge un tasto senza mostrarlo
09h  stampa la stringa in DS:DX, terminata da $
0Ah  legge una riga nel buffer in DS:DX
2Ah / 2Ch  data / ora
4Ch  fine programma

Ci sono anche INT 10h (testo, cursore, colori) e INT 16h (tastiera).
Grafica, file su disco e altri dispositivi non sono disponibili.

La sintassi è quella di MASM, TASM ed emu8086. Si può anche
scrivere solo ORG 100h e le istruzioni, senza segmenti.
"""


VERSIONE = "1.3"
LOGO = {150: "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",
        230: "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"}


# ============================================================ INTERFACCIA
def interfaccia():
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, font as tkfont

    ISTR = set("""MOV PUSH POP XCHG XLAT LEA LDS LES LAHF SAHF PUSHF POPF IN OUT ADD ADC INC AAA DAA SUB SBB DEC NEG CMP AAS DAS
 MUL IMUL AAM DIV IDIV AAD CBW CWD NOT SHL SAL SHR SAR ROL ROR RCL RCR AND TEST OR XOR REP REPE REPZ REPNE REPNZ MOVSB MOVSW CMPSB
 CMPSW SCASB SCASW LODSB LODSW STOSB STOSW CALL RET RETF JMP JE JZ JL JNGE JLE JNG JB JNAE JC JBE JNA JP JPE JO JS JNE JNZ JNL JGE
 JNLE JG JNB JAE JNC JNBE JA JNP JPO JNO JNS LOOP LOOPE LOOPZ LOOPNE LOOPNZ JCXZ INT INTO IRET CLC CMC STC CLD STD CLI STI HLT NOP""".split())
    DIRE = set("""SEGMENT ENDS ASSUME END DB DW DD DUP EQU ORG PROC ENDP MACRO ENDM LABEL PTR BYTE WORD OFFSET SEG STACK NEAR FAR
 .MODEL .CODE .DATA .STACK SMALL TINY PUBLIC EXTRN LOCAL TITLE INCLUDE""".split())
    RR = set("AX BX CX DX AH AL BH BL CH CL DH DL SI DI BP SP CS DS SS ES".split())
    TOK = re.compile(r"""(?P<com>;.*)|(?P<str>'[^'\n]*'?|"[^"\n]*"?)|(?P<num>\b\d[0-9A-Fa-f]*[hHbBdDoO]?\b)|(?P<par>\.?[A-Za-z_@?][\w@?$]*)""")
    COL16 = "#000000 #0000aa #00aa00 #00aaaa #aa0000 #aa00aa #aa5500 #c8c8c8 #666666 #5555ff #55ff55 #55ffff #ff5555 #ff55ff #ffff55 #ffffff".split()

    LEGGENDA = {"CF": ("Riporto", "il risultato non sta nel registro (senza segno)"), "ZF": ("Zero", "il risultato è zero"),
                "SF": ("Segno", "il risultato è negativo"), "OF": ("Overflow", "il risultato non sta nel registro (con segno)"),
                "PF": ("Parità", "numero pari di bit a 1 nel byte basso"), "AF": ("Ausiliario", "riporto dal bit 3 al bit 4 (BCD)"),
                "DF": ("Direzione", "stringhe: 0 in avanti, 1 all'indietro"), "IF": ("Interrupt", "1 = interruzioni abilitate")}

    class Doc:
        def __init__(d):
            d.file, d.sporco, d.arresti, d.P, d.M = None, False, set(), None, None
            d.corre, d.vecchi, d.video, d.errs, d.primo = False, {}, None, [], False
            d.quadro = d.ed = d.num = None
            d.nome = "Senza nome"

    class IDE(tk.Tk):
        def __init__(s, files=()):
            super().__init__(className="Ide8086")
            s.dpi()
            s.title("IDE 8086")
            s.mono = tkfont.Font(family="DejaVu Sans Mono", size=11)
            s.piccolo = tkfont.Font(family="DejaVu Sans Mono", size=10)
            s.forte = tkfont.Font(family="DejaVu Sans Mono", size=10, weight="bold")
            s.leg = tkfont.Font(family="DejaVu Sans", size=9)
            s.legf = tkfont.Font(family="DejaVu Sans", size=9, weight="bold")
            s.titolo = tkfont.Font(family="DejaVu Sans", size=10, weight="bold")
            for n in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
                tkfont.nametofont(n).configure(family="DejaVu Sans", size=10)
            st = ttk.Style(s); st.theme_use("clam")
            st.configure("Treeview", font=s.piccolo, rowheight=s.piccolo.metrics("linespace") + 6)
            st.configure("Via.TButton", font=s.titolo, foreground="white", background="#2e7d32")
            st.map("Via.TButton", background=[("disabled", "#cfd8dc"), ("active", "#388e3c")], foreground=[("disabled", "#607d8b")])
            s.docs, s.doc, s.dopo, s.conta = [], None, None, 0
            s.costruisci(); s.update_idletasks()
            w, h = s.winfo_screenwidth(), s.winfo_screenheight()
            s.geometry(f"{int(w*.9)}x{int(h*.85)}+{int(w*.05)}+{int(h*.04)}")
            s.minsize(700, 500)
            if h * .85 < s.des.winfo_reqheight() + s.leg.metrics("linespace") * 8: s.v_leg.set(False); s.vista()   # schermi bassi
            s.protocol("WM_DELETE_WINDOW", s.chiudi)
            s.after(200, lambda: s.sin.sashpos(0, int(s.sin.winfo_height() * .64)))
            for f in files:
                if os.path.exists(f): s.carica(f)
            if not s.docs: s.scheda(ESEMPI["1. Ciao"], nome="1. Ciao")
            s.aggiorna()

        def dpi(s):
            try:
                r = subprocess.run(["xrdb", "-query"], capture_output=True, text=True, timeout=3).stdout
                m = re.search(r"Xft\.dpi:\s*(\d+)", r)
                if m: s.tk.call("tk", "scaling", int(m[1]) / 72)
            except (OSError, subprocess.SubprocessError):
                pass

        # ------------------------------------------------ costruzione
        def costruisci(s):
            m = tk.Menu(s); s.config(menu=m)
            f = tk.Menu(m, tearoff=0); m.add_cascade(label="File", menu=f)
            for t, c, k in (("Nuovo", s.nuovo, "Ctrl+N"), ("Apri...", s.apri, "Ctrl+O"), ("Salva", s.salva, "Ctrl+S"),
                            ("Salva con nome...", s.salva_come, ""), ("Chiudi scheda", s.chiudi_scheda, "Ctrl+W")):
                f.add_command(label=t, command=c, accelerator=k)
            f.add_separator(); f.add_command(label="Esci", command=s.chiudi)
            e = tk.Menu(m, tearoff=0); m.add_cascade(label="Esempi", menu=e)
            for k in ESEMPI: e.add_command(label=k, command=lambda k=k: s.esempio(k))
            v = tk.Menu(m, tearoff=0); m.add_cascade(label="Testo", menu=v)
            v.add_command(label="Più grande", accelerator="Ctrl++", command=lambda: s.zoom(1))
            v.add_command(label="Più piccolo", accelerator="Ctrl+-", command=lambda: s.zoom(-1))
            g = tk.Menu(m, tearoff=0); m.add_cascade(label="Vista", menu=g)
            s.v_leg, s.v_cpu = tk.BooleanVar(s, True), tk.BooleanVar(s, True)
            g.add_checkbutton(label="Legenda dei flag", variable=s.v_leg, command=s.vista)
            g.add_checkbutton(label="Riquadro CPU", variable=s.v_cpu, command=s.vista)
            m.add_command(label="Guida", command=s.guida)
            m.add_command(label="Crediti", command=lambda: s.nb.select(s.q_cred))

            b = ttk.Frame(s, padding=6); b.pack(fill="x")
            s.b = {}
            for t, c in (("Nuovo", s.nuovo), ("Apri", s.apri), ("Salva", s.salva)):
                ttk.Button(b, text=t, command=c, width=len(t) + 1).pack(side="left", padx=1)
            ttk.Separator(b, orient="vertical").pack(side="left", fill="y", padx=8)
            for k, t, c, stile in (("esegui", "\u25b6 Esegui (F5)", s.esegui, "Via.TButton"), ("passo", "Passo (F10)", s.passo, "TButton"),
                                   ("indietro", "Indietro (F9)", s.indietro, "TButton"), ("pausa", "Pausa (F8)", s.pausa, "TButton"),
                                   ("stop", "Stop (Esc)", s.stop, "TButton")):
                s.b[k] = ttk.Button(b, text=t, command=c, style=stile); s.b[k].pack(side="left", padx=3)
            ttk.Label(b, text="  Velocità:").pack(side="left")
            s.vel = ttk.Combobox(b, state="readonly", width=12, values=["Massima", "10 al secondo", "3 al secondo", "1 al secondo"])
            s.vel.current(0); s.vel.pack(side="left", padx=3)
            s.stato = tk.Label(s, anchor="w", padx=10, pady=5, font=s.titolo); s.stato.pack(side="bottom", fill="x")

            oriz = ttk.PanedWindow(s, orient="horizontal"); oriz.pack(fill="both", expand=True, padx=6)
            sin = s.sin = ttk.PanedWindow(oriz, orient="vertical"); des = s.des = ttk.Frame(oriz)
            oriz.add(sin, weight=5); oriz.add(des, weight=3)
            # editor
            s.sch_doc = ttk.Notebook(sin); sin.add(s.sch_doc, weight=3); s.sch_doc.enable_traversal()
            s.sch_doc.bind("<<NotebookTabChanged>>", s.cambia_scheda)
            s.sch_doc.bind("<Button-1>", s.clic_scheda)
            s.sch_doc.bind("<Button-2>", lambda e: s.clic_scheda(e, True))
            # schermo + errori
            s.nb = ttk.Notebook(sin); sin.add(s.nb, weight=2)
            a = tk.Frame(s.nb, bg="black"); s.nb.add(a, text="  Schermo  ")
            s.sch = tk.Text(a, font=s.piccolo, bg="black", fg="#c8c8c8", width=80, height=11, wrap="none", padx=6, pady=4,
                            highlightthickness=2, highlightbackground="#444", highlightcolor="#66bb6a", cursor="xterm", insertwidth=0)
            vs = ttk.Scrollbar(a, command=s.sch.yview); vs.pack(side="right", fill="y"); s.sch.config(yscrollcommand=vs.set)
            s.sch.pack(fill="both", expand=True)
            for i, c in enumerate(COL16):
                s.sch.tag_configure(f"f{i}", foreground=c); s.sch.tag_configure(f"b{i}", background=c)
            s.sch.tag_configure("cur", background="#66bb6a")
            s.sch.bind("<Key>", s.tasto); s.sch.bind("<Button-1>", lambda e: (s.sch.focus_set(), "break")[1])
            er = ttk.Frame(s.nb); s.nb.add(er, text="  Errori  ")
            s.err = tk.Text(er, font=("DejaVu Sans", 10), wrap="word", state="disabled", padx=8, pady=6, height=8); s.err.pack(fill="both", expand=True)
            s.err.tag_configure("t", foreground="#c62828", font=s.titolo); s.err.tag_configure("e", foreground="#546e7a")
            cr = tk.Frame(s.nb, bg="white"); s.nb.add(cr, text="  Crediti  "); s.q_cred = cr
            s.logo = tk.PhotoImage(master=s, data=LOGO[230 if float(s.tk.call("tk", "scaling")) * 72 > 115 else 150])
            tk.Label(cr, image=s.logo, bg="white").pack(side="left", padx=(24, 20), pady=8)
            q = tk.Frame(cr, bg="white"); q.pack(side="left", fill="x", expand=True)
            tk.Label(q, text=f"IDE 8086  -  versione {VERSIONE}", font=s.titolo, bg="white", fg="#1565c0").pack(anchor="w")
            tk.Label(q, text="Sviluppato da Roberto Musa e Claude AI", font=("DejaVu Sans", 13, "bold"), bg="white", fg="#212121").pack(anchor="w", pady=(4, 4))
            l = tk.Label(q, text="www.robertomusa.it", font=("DejaVu Sans", 10, "underline"), bg="white", fg="#1565c0", cursor="hand2"); l.pack(anchor="w")
            l.bind("<Button-1>", lambda e: webbrowser.open("https://www.robertomusa.it"))
            tk.Label(q, text="Componenti: JWasm (assembler), Unicorn (emulazione CPU), Capstone (disassemblatore)", font=s.leg, bg="white", fg="#546e7a").pack(anchor="w", pady=(8, 0))
            # destra
            ttk.Label(des, text="Registri", font=s.titolo).pack(anchor="w", padx=6)
            g = tk.Frame(des, bg="white", bd=1, relief="solid"); g.pack(fill="x", padx=6, pady=(0, 6))
            s.lr = {}
            for i, r in enumerate(("AX", "BX", "CX", "DX")):
                for j, x in enumerate((r, r[0] + "H", r[0] + "L")):
                    tk.Label(g, text=x, font=s.forte, bg="white", fg="#1565c0").grid(row=i, column=j * 2, padx=(8, 2), sticky="e")
                    l = tk.Label(g, font=s.piccolo, bg="white", anchor="w"); l.grid(row=i, column=j * 2 + 1, sticky="w"); s.lr[x] = l
            for i, r in enumerate(("SI", "DI", "BP", "SP", "CS", "DS", "SS", "ES", "IP")):
                q, c = divmod(i, 3)
                tk.Label(g, text=r, font=s.forte, bg="white", fg="#1565c0").grid(row=5 + q, column=c * 2, padx=(8, 2), sticky="e")
                l = tk.Label(g, font=s.piccolo, bg="white", anchor="w"); l.grid(row=5 + q, column=c * 2 + 1, sticky="w"); s.lr[r] = l
            for c in (1, 3, 5): g.columnconfigure(c, weight=1)
            fl = tk.Frame(des); fl.pack(fill="x", padx=6, pady=(0, 6))
            s.lf = {}
            for i, (n, _) in enumerate(FLAG):
                l = tk.Label(fl, text=f"{n} 0", font=s.forte, relief="solid", bd=1, padx=4, pady=2); l.grid(row=0, column=i, sticky="ew", padx=1); s.lf[n] = l
                fl.columnconfigure(i, weight=1)
            s.dopo_flag = fl
            lg = s.q_leg = tk.Frame(des, bg="white", bd=1, relief="solid"); lg.pack(fill="x", padx=6, pady=(0, 6))
            s.ll = {}
            for i, (n, _) in enumerate(FLAG):
                nome, spiega_f = LEGGENDA[n]
                l = tk.Label(lg, text=f"{n}  {nome}", font=s.legf, bg="white", fg="#1565c0", anchor="w"); l.grid(row=i, column=0, sticky="w", padx=(8, 6))
                m = tk.Label(lg, text=spiega_f, font=s.leg, bg="white", fg="#546e7a", anchor="w"); m.grid(row=i, column=1, sticky="w")
                s.ll[n] = (l, m)
            lg.columnconfigure(1, weight=1)
            q = s.q_cpu = ttk.Frame(des); q.pack(fill="x", padx=6)
            ttk.Label(q, text="CPU: prelievo delle istruzioni", font=s.titolo).pack(anchor="w")
            s.cpu = tk.Text(q, font=s.piccolo, height=13, width=50, wrap="none", bg="white", fg="#212121", bd=1, relief="solid", highlightthickness=0, padx=8, pady=4, state="disabled")
            s.cpu.pack(fill="x", pady=(0, 6))
            for t, o in (("k", dict(foreground="#1565c0", font=s.forte)), ("ir", dict(background="#fff176")), ("op", dict(background="#ffb300", font=s.forte)), ("leg", dict(font=s.leg)), ("coda", dict(background="#b3e5fc")),
                         ("via", dict(foreground="#b0bec5")), ("no", dict(foreground="#d50000", overstrike=True)), ("nota", dict(foreground="#546e7a", font=s.leg)),
                         ("allarme", dict(foreground="#d50000", font=s.legf))): s.cpu.tag_configure(t, **o)
            nd = ttk.Notebook(des); nd.pack(fill="both", expand=True, padx=6)
            def tabella(nome, col):
                q = ttk.Frame(nd); nd.add(q, text=f" {nome} ")
                t = ttk.Treeview(q, columns=[c for c, _ in col], show="headings", height=3)
                y = ttk.Scrollbar(q, command=t.yview); y.pack(side="right", fill="y"); t.config(yscrollcommand=y.set)
                for c, l in col: t.heading(c, text=c, anchor="w"); t.column(c, width=l, anchor="w")
                t.tag_configure("nuovo", foreground="#d50000"); t.tag_configure("cima", background="#fff9c4")
                t.pack(fill="both", expand=True); return t
            s.tv = tabella("Variabili", (("Nome", 90), ("Valore hex", 150), ("Decimale o testo", 160)))
            s.ts = tabella("Stack", (("Indirizzo", 110), ("Valore hex", 100), ("Decimale", 90)))
            q = ttk.Frame(nd); nd.add(q, text=" Memoria ")
            r = ttk.Frame(q); r.pack(fill="x", pady=3)
            ttk.Label(r, text="Segmento:offset").pack(side="left")
            s.ind = ttk.Entry(r, width=12, font=s.piccolo); s.ind.insert(0, "DS:0000"); s.ind.pack(side="left", padx=4)
            s.ind.bind("<Return>", lambda e: s.aggiorna())
            s.mem = tk.Text(q, font=s.piccolo, state="disabled", wrap="none", width=40, height=3); s.mem.pack(fill="both", expand=True)

            for k, c in (("<F5>", s.esegui), ("<F10>", s.passo), ("<F9>", s.indietro), ("<F8>", s.pausa), ("<Escape>", s.stop), ("<Control-n>", s.nuovo),
                         ("<Control-o>", s.apri), ("<Control-s>", s.salva), ("<Control-w>", s.chiudi_scheda), ("<Control-plus>", lambda: s.zoom(1)), ("<Control-minus>", lambda: s.zoom(-1))):
                s.bind_all(k, lambda e, c=c: (c(), "break")[1])

        # ------------------------------------------------ file ed editor
        def vista(s):
            s.q_leg.pack_forget(); s.q_cpu.pack_forget()
            prima = s.dopo_flag
            if s.v_leg.get(): s.q_leg.pack(fill="x", padx=6, pady=(0, 6), after=prima); prima = s.q_leg
            if s.v_cpu.get(): s.q_cpu.pack(fill="x", padx=6, after=prima)

        def zoom(s, d):
            for f in (s.mono, s.piccolo, s.forte, s.leg, s.legf): f.configure(size=max(7, min(24, f.cget("size") + d)))
            ttk.Style(s).configure("Treeview", rowheight=s.piccolo.metrics("linespace") + 6)
            s.numeri()

        def testo(s): return s.ed.get("1.0", "end-1c")

        def scheda(s, testo, file=None, nome=None):
            """Apre il testo in una nuova scheda (riusa quella corrente se e' intatta e vuota)."""
            d = Doc()
            d.quadro = ed = ttk.Frame(s.sch_doc)
            d.num = tk.Canvas(ed, width=60, bg="#eceff1", highlightthickness=0); d.num.pack(side="left", fill="y")
            sb = ttk.Scrollbar(ed); sb.pack(side="right", fill="y")
            d.ed = t = tk.Text(ed, font=s.mono, undo=True, wrap="none", width=60, height=16, bg="white", fg="#212121", insertwidth=2, padx=6)
            t.pack(fill="both", expand=True)
            def scorre(*a): sb.set(*a); s.after_idle(lambda: s.numeri(d))
            t.config(yscrollcommand=scorre); sb.config(command=t.yview)
            for g, c in (("istr", "#1565c0"), ("dire", "#8e24aa"), ("reg", "#c62828"), ("num", "#ef6c00"), ("str", "#2e7d32"), ("com", "#78909c")):
                t.tag_configure(g, foreground=c)
            t.tag_configure("err", background="#ffcdd2"); t.tag_configure("ora", background="#fff176"); t.tag_raise("sel")
            t.insert("1.0", testo.replace("\r\n", "\n").replace("\t", "    "))
            t.edit_reset(); t.edit_modified(False); t.mark_set("insert", "1.0")
            t.bind("<<Modified>>", lambda e: s.modificato(d))
            t.bind("<Tab>", lambda e: (t.insert("insert", "    "), "break")[1])
            t.bind("<Return>", s.acapo)
            d.num.bind("<Button-1>", s.arresto)
            s.conta += file is None and nome is None
            d.file, d.nome = file, os.path.basename(file) if file else nome or f"Senza nome {s.conta}"
            s.docs.append(d); s.sch_doc.add(ed, text=""); s.nome(d)
            s.sch_doc.select(ed); s.attiva_doc(d); s.colora(d)
            return d

        def cambia_scheda(s, e=None):
            q = s.sch_doc.select()
            d = next((x for x in s.docs if str(x.quadro) == q), None)
            if d and d is not s.doc: s.attiva_doc(d)

        def attiva_doc(s, d):
            if s.doc and s.doc is not d and s.corre: s.pausa()
            s.doc = d
            s.errori(d.errs, False); s.nome(d); s.dipingi(d.video); s.aggiorna()
            d.ed.focus_set()

        def clic_scheda(s, e, centrale=False):
            try: i = s.sch_doc.index(f"@{e.x},{e.y}")
            except tk.TclError: return None
            if not isinstance(i, int): return None
            largo = s.leg.measure("\u00d7") + 16   # la x e' nel bordo destro della linguetta
            try: j = s.sch_doc.index(f"@{e.x + largo},{e.y}")
            except tk.TclError: j = None
            if centrale or j != i:
                s.chiudi_scheda(next(x for x in s.docs if str(x.quadro) == s.sch_doc.tabs()[i])); return "break"
            return None

        def chiudi_scheda(s, d=None):
            d = d or s.doc
            if d is not s.doc: s.sch_doc.select(d.quadro); s.attiva_doc(d)
            if not s.conferma(d): return False
            s.stop()
            i = s.docs.index(d); s.docs.remove(d); s.doc = None
            s.sch_doc.forget(d.quadro); d.quadro.destroy()
            if s.docs:
                n = s.docs[min(i, len(s.docs) - 1)]; s.sch_doc.select(n.quadro); s.attiva_doc(n)
            else: s.scheda(NUOVO)
            return True

        def nome(s, d=None):
            d = d or s.doc
            s.sch_doc.tab(d.quadro, text=f"{'* ' if d.sporco else ''}{d.nome}  \u00d7")
            if d is s.doc: s.title(("* " if d.sporco else "") + d.nome + " - IDE 8086")

        def modificato(s, d):
            if d.ed.edit_modified():
                d.ed.edit_modified(False)
                d.sporco = True; s.nome(d)
                d.ed.tag_remove("err", "1.0", "end"); s.colora(d)

        def acapo(s, e):
            r = s.ed.get("insert linestart", "insert"); s.ed.insert("insert", "\n" + re.match(r"\s*", r)[0]); s.ed.see("insert"); return "break"

        def colora(s, d=None):
            d = d or s.doc; ed = d.ed; t = ed.get("1.0", "end-1c")
            for g in ("istr", "dire", "reg", "num", "str", "com"): ed.tag_remove(g, "1.0", "end")
            for i, r in enumerate(t.split("\n"), 1):
                for m in TOK.finditer(r):
                    k, w = m.lastgroup, m[0].upper()
                    if k == "par": k = "istr" if w in ISTR else "dire" if w in DIRE else "reg" if w in RR else None
                    if k: ed.tag_add(k, f"{i}.{m.start()}", f"{i}.{m.end()}")
            s.after_idle(lambda: s.numeri(d))

        def numeri(s, d=None):
            d = d or s.doc
            if d not in s.docs: return
            d.num.delete("all")
            w = s.mono.measure("00000") + 14; d.num.config(width=w)
            i = d.ed.index("@0,0")
            while True:
                z = d.ed.dlineinfo(i)
                if not z: break
                n = int(i.split(".")[0])
                if n in d.arresti: d.num.create_oval(3, z[1] + z[3] // 2 - 6, 15, z[1] + z[3] // 2 + 6, fill="#e53935", outline="")
                d.num.create_text(w - 6, z[1], anchor="ne", text=n, font=s.mono, fill="#607d8b")
                j = d.ed.index(f"{i}+1line linestart")
                if j == i: break
                i = j

        def arresto(s, e):
            n = int(s.ed.index(f"@0,{e.y}").split(".")[0]); s.arresti ^= {n}; s.numeri()

        def conferma(s, d):
            if not d.sporco: return True
            r = messagebox.askyesnocancel("IDE 8086", f"Vuoi salvare le modifiche a \"{d.nome}\"?")
            return False if r is None else s.salva() if r else True

        def nuovo(s): s.scheda(NUOVO)
        def esempio(s, k): s.scheda(ESEMPI[k], nome=k.split(" (")[0])
        def apri(s):
            for f in filedialog.askopenfilenames(filetypes=[("Assembly", "*.asm *.ASM *.txt"), ("Tutti", "*")]): s.carica(f)
        def carica(s, f):
            f = os.path.abspath(f)
            for d in s.docs:
                if d.file == f: s.sch_doc.select(d.quadro); s.attiva_doc(d); return
            try: b = open(f, "rb").read()
            except OSError as e: messagebox.showerror("IDE 8086", str(e)); return
            try: t = b.decode("utf-8-sig")
            except UnicodeDecodeError: t = b.decode("cp1252", "replace")
            s.scheda(t, f)
        def salva(s): return s._salva(s.doc.file) if s.doc.file else s.salva_come()
        def salva_come(s):
            f = filedialog.asksaveasfilename(defaultextension=".asm", filetypes=[("Assembly", "*.asm")])
            return s._salva(os.path.abspath(f)) if f else False
        def _salva(s, f):
            t = s.testo()
            try:
                with open(f, "w", encoding="utf-8") as h: h.write(t + "\n" * (not t.endswith("\n")))
            except OSError as e: messagebox.showerror("IDE 8086", str(e)); return False
            s.doc.file, s.doc.nome, s.doc.sporco = f, os.path.basename(f), False; s.nome(); return True
        def chiudi(s):
            for d in list(s.docs):
                if d.sporco:
                    s.sch_doc.select(d.quadro); s.attiva_doc(d); s.update()
                    if not s.conferma(d): return
            s.stop(); s.destroy()
        def guida(s):
            w = tk.Toplevel(s); w.title("Guida"); t = tk.Text(w, font=s.piccolo, width=74, height=34, padx=14, pady=10, wrap="word")
            t.insert("1.0", GUIDA); t.config(state="disabled"); t.pack(fill="both", expand=True)

        # ------------------------------------------------ esecuzione
        def errori(s, l, segna=True):
            s.doc.errs = l
            s.err.config(state="normal"); s.err.delete("1.0", "end")
            for i, (n, m, sp) in enumerate(l):
                tag = f"r{i}"
                s.err.insert("end", (f"Riga {n}: " if n else "") + (sp or m) + "\n", ("t", tag))
                if sp: s.err.insert("end", f"      messaggio dell'assembler: {m}\n", ("e", tag))
                if n:
                    s.err.tag_bind(tag, "<Button-1>", lambda e, n=n: (s.ed.see(f"{n}.0"), s.ed.mark_set("insert", f"{n}.0"), s.ed.focus_set()))
                    if segna: s.ed.tag_add("err", f"{n}.0", f"{n}.0 lineend+1c")
            if not l: s.err.insert("end", "Nessun errore.")
            s.err.config(state="disabled")
            s.nb.tab(1, text=f"  Errori ({len(l)})  " if l else "  Errori  ")

        def prepara(s):
            s.ed.tag_remove("err", "1.0", "end")
            s.P = assembla(s.testo())
            s.errori(s.P.errori)
            if s.P.errori:
                s.nb.select(1)
                n = s.P.errori[0][0]
                if n: s.ed.see(f"{n}.0")
                s.M = None; s.aggiorna()
                s.scrivi_stato(f"Ci sono {len(s.P.errori)} errori: correggili e riprova" if len(s.P.errori) > 1 else "C'è un errore: correggilo e riprova", "#ffcdd2")
                return False
            s.M, s.vecchi, s.video = Macchina(s.P), {}, None
            s.ed.config(state="disabled"); s.nb.select(0)
            return True

        def attiva(s): return s.M is not None and s.M.stato not in ("finito", "errore")

        def esegui(s):
            if s.corre: return
            nuovo = not s.attiva()
            if nuovo and not s.prepara(): return
            if s.M.stato == "pausa": s.M.stato = "pronto"
            s.corre, s.primo = True, True
            s.sch.focus_set(); s.giro()

        def giro(s):
            s.dopo = None
            if not s.corre or not s.M: return
            M, v = s.M, s.vel.current()
            if v:
                if s.fermo_su_arresto(): return
                M.esegui(1, True)
            else:
                fine = time.time() + .025
                while time.time() < fine and M.stato == "pronto" or (M.stato == "attesa" and M.tasti):
                    if s.fermo_su_arresto(): return
                    M.arresti = {s.P.indirizzi[n] for n in s.arresti if n in s.P.indirizzi}
                    M.esegui(3000)
            if M.stato in ("finito", "errore", "pausa"): s.corre = False
            s.aggiorna()
            if s.corre: s.dopo = s.after([5, 100, 333, 1000][v] if M.stato != "attesa" else 40, s.giro)

        def fermo_su_arresto(s):
            n = s.P.righe.get(s.M.pc)
            if not s.primo and n in s.arresti and s.P.indirizzi.get(n) == s.M.pc:
                s.corre = False; s.M.messaggio = f"Fermo al punto di arresto, riga {n}"; s.aggiorna(); return True
            s.primo = False; return False

        def passo(s):
            if s.corre: s.pausa()
            if not s.attiva():
                if s.prepara(): s.aggiorna()
                return
            if s.M.stato == "pausa": s.M.stato = "pronto"
            s.M.messaggio = ""
            s.M.esegui(1, True)
            if s.M.stato == "attesa": s.sch.focus_set()
            s.aggiorna()

        def indietro(s):
            if s.corre: s.pausa()
            if s.M and s.M.indietro(): s.aggiorna()
            elif s.M: s.scrivi_stato("Non posso tornare più indietro (funziona dopo i passi singoli, non dopo Esegui alla velocità massima)", "#eceff1")

        def pausa(s):
            if s.corre:
                s.corre = False
                if s.dopo: s.after_cancel(s.dopo); s.dopo = None
                s.aggiorna()

        def stop(s):
            s.corre = False
            if s.dopo: s.after_cancel(s.dopo); s.dopo = None
            if s.M: s.M = None
            s.ed.config(state="normal"); s.aggiorna()

        def tasto(s, e):
            if e.keysym in ("F5", "F8", "F9", "F10", "Escape"): return None
            if e.state & 4 and e.keysym.lower() in ("n", "o", "s", "w", "tab"): return None
            if not s.attiva(): return "break"
            sp = {"Up": 0x48, "Down": 0x50, "Left": 0x4B, "Right": 0x4D, "Home": 0x47, "End": 0x4F, "Prior": 0x49, "Next": 0x51, "Delete": 0x53, "Insert": 0x52}
            if e.keysym in sp: s.M.tasti.append((0, sp[e.keysym]))
            elif e.keysym in ("Return", "KP_Enter"): s.M.tasti.append((13, 0x1C))
            elif e.keysym == "BackSpace": s.M.tasti.append((8, 0x0E))
            elif e.char:
                b = e.char.encode("cp437", "ignore")
                if b: s.M.tasti.append((b[0], 0))
            if not s.corre and s.M.stato == "attesa":   # stavo andando a passi: completa l'istruzione
                s.M.esegui(1, True); s.aggiorna()
            return "break"

        # ------------------------------------------------ visualizzazione
        def scrivi_stato(s, t, c): s.stato.config(text=t, bg=c, fg="#212121")

        def mostra_stato(s):
            M = s.M
            if not M: return s.scrivi_stato("Premi Esegui per avviare tutto, oppure Passo per un'istruzione alla volta", "#eceff1")
            if M.stato == "errore": return s.scrivi_stato("ERRORE: " + M.messaggio, "#ffcdd2")
            if M.stato == "finito": return s.scrivi_stato(M.messaggio + "  -  premi Stop per modificare il codice", "#c8e6c9")
            if M.stato == "attesa": return s.scrivi_stato("Il programma aspetta un tasto: clicca sullo schermo nero e scrivi", "#ffe082")
            if M.messaggio: return s.scrivi_stato(M.messaggio, "#fff9c4")
            if s.corre: return s.scrivi_stato("In esecuzione...", "#bbdefb")
            n = s.P.righe.get(M.pc)
            s.scrivi_stato(f"Prossima istruzione: riga {n}" if n else "In pausa", "#fff9c4")

        def aggiorna(s):
            M, vivo = s.M, s.attiva()
            for k, on in (("esegui", not s.corre), ("passo", True), ("indietro", bool(M and M.giornale) and not s.corre), ("pausa", s.corre), ("stop", M is not None)):
                s.b[k].config(state="normal" if on else "disabled")
            s.b["esegui"].config(text="\u25b6 Continua (F5)" if vivo and not s.corre else "\u25b6 Esegui (F5)")
            s.ed.tag_remove("ora", "1.0", "end")
            s.mostra_stato()
            ora = {}
            def cambia(k, v):
                ora[k] = v
                return k in s.vecchi and s.vecchi[k] != v
            for r in ("AX", "BX", "CX", "DX"):
                v = M[r] if M else 0
                for k, x, t in ((r, v, f"{v:04X} ({v})"), (r[0] + "H", v >> 8, f"{v>>8:02X}"), (r[0] + "L", v & 255, f"{v&255:02X} ({v&255})")):
                    s.lr[k].config(text=t if M else "-", fg="#d50000" if cambia(k, x) else "#212121")
            for r in ("SI", "DI", "BP", "SP", "CS", "DS", "SS", "ES", "IP"):
                v = M[r] if M else 0
                s.lr[r].config(text=f"{v:04X}" if M else "-", fg="#d50000" if cambia(r, v) else "#212121")
            f = M.uc.reg_read(EFL) if M else 0
            for n, b in FLAG:
                v = f >> b & 1
                s.ll[n][0].config(bg="#a5d6a7" if v else "white"); s.ll[n][1].config(bg="#a5d6a7" if v else "white")
                s.lf[n].config(text=f"{n} {v}", bg="#a5d6a7" if v else "#eceff1", fg="#d50000" if cambia(n, v) else "#212121")
            s.tv.delete(*s.tv.get_children()); s.ts.delete(*s.ts.get_children())
            s.mem.config(state="normal"); s.mem.delete("1.0", "end")
            if M:
                if s.corre and s.vel.current() == 0: s.disegna()
                n = s.P.righe.get(M.pc)
                if n and vivo and not (s.corre and s.vel.current() == 0 and M.stato != "attesa"):
                    s.ed.tag_add("ora", f"{n}.0", f"{n}.0 lineend+1c"); s.ed.tag_raise("ora"); s.ed.see(f"{n}.0")
                for nome, dim, q, a in s.P.variabili:
                    k = min(q, 24); b = M.leggi(a, k * dim)
                    vv = [int.from_bytes(b[i:i + dim], "little") for i in range(0, len(b), dim)]
                    hx = " ".join(f"{x:0{dim*2}X}" for x in vv) + (" ..." if q > k else "")
                    if dim == 1 and q > 1 and sum(32 <= x < 127 for x in vv) > len(vv) * .6:
                        de = "".join(chr(x) if 32 <= x < 127 else "." for x in vv)
                    else:
                        de = " ".join(map(str, vv))
                        if dim == 1 and q == 1 and 32 < vv[0] < 127: de += f"  '{chr(vv[0])}'"
                    s.tv.insert("", "end", values=(nome, hx, de), tags=("nuovo",) if cambia("v" + nome, b) else ())
                sp = M["SP"]
                for i in range(10):
                    o = sp + 2 * i
                    if o > 0xFFFE: break
                    v = int.from_bytes(M.leggi(M["SS"] * 16 + o, 2), "little")
                    s.ts.insert("", "end", values=(f"{M['SS']:04X}:{o:04X}" + (" < SP" if not i else ""), f"{v:04X}", v), tags=("cima",) if not i else ())
                m = re.match(r"\s*(\w+)\s*:\s*([0-9A-Fa-f]{1,4})", s.ind.get())
                if m:
                    try:
                        sg = M[m[1].upper()] if m[1].upper() in REG else int(m[1], 16) & 0xFFFF
                        for i in range(16):
                            o = (int(m[2], 16) + i * 8) & 0xFFFF
                            b = M.leggi(sg * 16 + o, 8)
                            s.mem.insert("end", f"{sg:04X}:{o:04X}  {b.hex(' ').upper()}  {''.join(chr(x) if 32 <= x < 127 else '.' for x in b)}\n")
                    except ValueError: s.mem.insert("end", "Scrivi per esempio DS:0000")
                else: s.mem.insert("end", "Scrivi per esempio DS:0000")
            s.mem.config(state="disabled")
            if not (s.corre and s.vel.current() == 0 and M and M.stato != "attesa"): s.mostra_cpu()
            s.vecchi = ora if M else {}
            s.disegna()

        def disegna(s):
            M = s.M
            if not M: return
            b = M.leggi(VIDEO, 4000); cur = (M.riga, M.col, M.stato == "attesa")
            if (b, cur) == s.video: return
            s.video = (b, cur)
            s.dipingi(s.video)

        def dipingi(s, video):
            s.sch.delete("1.0", "end")
            if not video: return
            b, (riga, col, _) = video
            for r in range(25):
                x = b[r * 160:r * 160 + 160]; t = bytes(c if c >= 32 else 32 for c in x[::2]).decode("cp437"); at = x[1::2]
                i = 0
                while i < 80:
                    j = i
                    while j < 80 and at[j] == at[i]: j += 1
                    s.sch.insert("end", t[i:j], (f"f{at[i]&15}", f"b{at[i]>>4&7}")); i = j
                if r < 24: s.sch.insert("end", "\n")
            s.sch.tag_add("cur", f"{riga+1}.{col}"); s.sch.tag_raise("cur"); s.sch.see(f"{riga+1}.0")

        def mostra_cpu(s):
            M, w = s.M, s.cpu
            w.config(state="normal"); w.delete("1.0", "end")
            def p(*z):
                for i in range(0, len(z), 2): w.insert("end", z[i], z[i + 1])
            if not M: p("Premi Passo per vedere come la CPU preleva\nle istruzioni dalla memoria.", "nota")
            else:
                c = M.coda(); b, n = c["b"], c["n"]; cs, ip = M["CS"], M["IP"]
                p("PC ", "k", f"CS:IP = {cs:04X}:{ip:04X}", "", f"   indirizzo fisico {M.pc:05X}h\n", "nota")
                p("IR ", "k", b[:n].hex(" ").upper(), "ir", "  " + c["testo"] + "\n", "")
                parti = c["parti"]
                ops = [z for z in parti if z[0] == "op"]
                if ops: p("OpCode ", "k", ops[0][1].hex().upper(), "op", " = " + ops[0][2] + "\n", "leg")
                altri = [z for z in parti if z[0] != "op"]
                if altri:
                    for j, (_, q, t) in enumerate(altri[:3]): p("   " if j == 0 else "\n   ", "", q.hex(" ").upper(), "ir", " = " + t, "nota")
                    p("\n", "")
                else: p("   nessun altro byte: basta l'OpCode\n", "nota")
                p("Memoria  ", "k", f"da {cs:04X}:{ip:04X}\n  ", "nota")
                for i in range(14):
                    p(f"{b[i]:02X}", "ir" if i < n else "coda" if i < n + CODA else "via", " ", "ir" if i < n - 1 else "coda" if n <= i < n + CODA - 1 else "")
                p("\nCoda ", "k", " 6 byte già precaricati, contengono:\n", "nota")
                for t, tutto, o in c["dentro"][:3]:
                    p("   ", "", f"{o:02X}", "coda", "  " + (t if tutto else t.split()[0] + "... (arrivata a metà)") + "\n", "")
                if len(c["dentro"]) > 3: p(f"   e altre {len(c['dentro']) - 3}\n", "nota")
                if c["motivo"]:
                    p({"salto": "Salto: coda svuotata. Scartati ", "int": "INT: coda svuotata. Scartati "}[c["motivo"]], "allarme", c["persi"].hex(" ").upper() + "\n", "no")
                elif M.ultima and M.stato not in ("attesa",): p("In sequenza: i byte erano già nella coda.\n", "nota")
                else: p("\n", "")
                p("Ora un possibile salto: la coda potrebbe non servire." if c["salto"] else "L'8086 non prevede i salti: precarica in sequenza.", "nota")
            w.config(state="disabled")

    def delega(n):
        return property(lambda s: getattr(s.doc, n), lambda s, v: setattr(s.doc, n, v))
    for n in ("ed", "P", "M", "corre", "arresti", "vecchi", "video", "primo"): setattr(IDE, n, delega(n))
    return IDE


if __name__ == "__main__":
    interfaccia()(sys.argv[1:]).mainloop()
FINE_IDE8086
"$PY" -c 'import tkinter, unicorn, capstone'
printf '#!/bin/sh\nexec %s /opt/ide8086/ide8086.py "$@"\n' "$PY" > /usr/local/bin/ide8086
chmod 755 /usr/local/bin/ide8086
cat > /opt/ide8086/icona.svg <<'S'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><g fill="#90a4ae"><path d="M14 4h5v56h-5zM25 4h5v56h-5zM36 4h5v56h-5zM47 4h5v56h-5z"/></g><rect x="6" y="14" width="54" height="36" rx="4" fill="#263238"/><text x="33" y="38" font-family="monospace" font-size="17" font-weight="bold" text-anchor="middle" fill="#66bb6a">8086</text></svg>
S
cat > /usr/share/applications/ide8086.desktop <<'S'
[Desktop Entry]
Type=Application
Name=IDE 8086
Comment=Scrivi ed esegui programmi Assembly 8086
Exec=ide8086 %f
Icon=/opt/ide8086/icona.svg
Categories=Development;Education;
StartupWMClass=Ide8086
S
echo; echo "FATTO. Lo trovi nel menu come 'IDE 8086', oppure scrivi: ide8086"
