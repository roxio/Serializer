#!/usr/bin/env python3
"""
srial_dump.py
Bezpieczny fuzzer do wykrywania "read-like" ramek przez port szeregowy.

Uwaga: skrypt wysyła RAMKI testowe. Nie wysyła świadomie komend zapisu/erase, ale każde wysyłanie nieznanych ramek niesie ryzyko. Najpierw zrób backup.

Przykład:
  python serial_dump.py --port COM7 --outdir results --baud 9600,19200,38400 --max-cmd 0x3F

Parametry:
 - --port       : COM port (np. COM7)
 - --baud       : lista baudów rozdzielona przecinkami (domyślnie 9600,19200,38400)
 - --outdir     : katalog wyników (domyślnie ./tk11_bruteforce_results)
 - --headers    : nagłówki (hex) oddzielone przecinkami; domyślnie "AA,AB,55,A5,7E,CC"
 - --cmd-range  : zakres komend do testowania (start-end, hex), domyślnie 00-3F
 - --lengths    : lista długości payload do testowania (domyślnie 0,1,2,4)
 - --checksums  : metody sumy: none,sum8,xor8  (domyślnie "none,sum8,xor8")
 - --delay      : opóźnienie między wysyłkami w sekundach (domyślnie 0.05)
 - --max-per-baud : limit testów na jeden baud (jeśli chcesz trzymać czas krótszy)
 - --dry-run    : tylko pokaż ramki, nie wysyłaj
 - Ctrl+C przerwie działanie

Wyniki:
 - Pełny log komunikacji: <outdir>/comm.log (tekst TX/RX z timestampami)
 - Każda sensowna odpowiedź (>0 bajtów i nie-trywialna) zapisana jako plik binarny z opisem parametrów.
"""
import argparse, serial, time, os, sys, binascii
from datetime import datetime

def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--port", required=True)
    p.add_argument("--baud", default="9600,19200,38400")
    p.add_argument("--outdir", default="./tk11_bruteforce_results")
    p.add_argument("--headers", default="AA,AB,55,A5,7E,CC")
    p.add_argument("--cmd-range", default="00-3F", help="hex start-end (inclusive), e.g. 00-FF")
    p.add_argument("--lengths", default="0,1,2,4")
    p.add_argument("--checksums", default="none,sum8,xor8")
    p.add_argument("--delay", type=float, default=0.05)
    p.add_argument("--max-per-baud", type=int, default=0, help="0 = no limit")
    p.add_argument("--dry-run", action="store_true")
    return p.parse_args()

def hex_to_bytes(s):
    s = s.strip().replace("0x","").replace(" ", "")
    return bytes.fromhex(s) if s else b""

def make_checksum(data, method):
    if method == "none":
        return b""
    if method == "sum8":
        s = sum(data) & 0xFF
        return bytes([s])
    if method == "xor8":
        x = 0
        for b in data:
            x ^= b
        return bytes([x])
    raise ValueError("Unknown checksum")

def build_frame(header_bytes, cmd_byte, length, checksum_method):
    # Simple template: [header][cmd][len][payload zeros...][checksum?]
    payload = bytes([0]*length)
    core = header_bytes + bytes([cmd_byte]) + bytes([length]) + payload
    chk = make_checksum(core, checksum_method)
    return core + chk

def is_interesting(resp_bytes):
    # heurystyka: niezerowe i nie-trywialne (nie same zera, nie ASCII tylko newline)
    if not resp_bytes:
        return False
    if all(b==0x00 for b in resp_bytes):
        return False
    # przydatne: jeśli zawiera minimalnie kilka różnych bajtów — uznajemy za interesujące
    if len(set(resp_bytes)) == 1 and len(resp_bytes) < 4:
        return False
    return True

def timestamp():
    return datetime.now().strftime("%Y%m%d_%H%M%S.%f")[:-3]

def main():
    args = parse_args()
    baud_list = [int(x) for x in args.baud.split(",") if x.strip()]
    headers = [hex_to_bytes(x) for x in args.headers.split(",") if x.strip()]
    crange = args.cmd_range.split("-")
    cmd_start = int(crange[0],16); cmd_end = int(crange[1],16)
    lengths = [int(x) for x in args.lengths.split(",") if x.strip()]
    checksums = [x for x in args.checksums.split(",") if x.strip()]

    os.makedirs(args.outdir, exist_ok=True)
    comm_log_path = os.path.join(args.outdir, "comm.log")
    comm_log = open(comm_log_path, "a", buffering=1)  # line buffered

    def log_line(prefix, data):
        t = timestamp()
        comm_log.write(f"{t} {prefix} {binascii.hexlify(data).upper().decode()}\n")

    print("PARAMS:", "bauds", baud_list, "headers", [binascii.hexlify(h).decode() for h in headers],
          "cmds", hex(cmd_start), "-", hex(cmd_end), "lengths", lengths, "checksums", checksums)
    if args.dry_run:
        print("DRY RUN: pokazano parametry, nic nie wysyłamy.")
        comm_log.close()
        return

    try:
        for baud in baud_list:
            print(f"\n=== Testing baud {baud} ===")
            try:
                ser = serial.Serial(args.port, baud, timeout=0.5)
            except Exception as e:
                print("Nie mogę otworzyć portu przy tym baud:", baud, e)
                continue

            tests_done = 0
            try:
                for header in headers:
                    for cmd in range(cmd_start, cmd_end+1):
                        for length in lengths:
                            for chk in checksums:
                                frame = build_frame(header, cmd, length, chk)
                                # safety: avoid sending very long frames
                                if len(frame) > 256:
                                    continue
                                # send
                                try:
                                    ser.reset_input_buffer()
                                    ser.reset_output_buffer()
                                except:
                                    pass
                                ser.write(frame)
                                log_line("TX", frame)
                                # give device time to respond
                                time.sleep(args.delay)
                                # read available
                                resp = bytearray()
                                # read loop with short sleeps to collect full response
                                end_time = time.time() + 0.6
                                while time.time() < end_time:
                                    chunk = ser.read(4096)
                                    if chunk:
                                        resp += chunk
                                        # small pause to allow more
                                        time.sleep(0.02)
                                    else:
                                        # no data this iteration
                                        time.sleep(0.01)
                                resp = bytes(resp)
                                log_line("RX", resp)
                                tests_done += 1

                                if is_interesting(resp):
                                    # zapisz plik z odpowiedzią i metadanymi
                                    tag = f"baud{baud}_hdr{binascii.hexlify(header).decode()}_cmd{cmd:02X}_len{length}_chk{chk}"
                                    safe_tag = tag.replace(" ", "").replace("/", "_")
                                    fname = os.path.join(args.outdir, f"resp_{safe_tag}_{timestamp()}.bin")
                                    with open(fname, "wb") as gf:
                                        gf.write(resp)
                                    print(f"[+] Interesting response saved: {os.path.basename(fname)}  len={len(resp)}")
                                # optional limit
                                if args.max_per_baud and tests_done >= args.max_per_baud:
                                    raise StopIteration
            except StopIteration:
                print("Limit testów na ten baud osiągnięty.")
            finally:
                try:
                    ser.close()
                except:
                    pass
    except KeyboardInterrupt:
        print("\nPrzerwany przez użytkownika.")
    finally:
        comm_log.close()
        print("Zakończono. Log:", comm_log_path)
        print("Przejrzyj pliki w", args.outdir, "aby znaleźć potencjalne odpowiedzi.")

if __name__ == "__main__":
    main()
