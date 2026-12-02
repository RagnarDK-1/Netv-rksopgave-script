#!/usr/bin/env python3
"""
TLS-krypteret TCP-server (opgave 1.7) - samme protokol som 1.6.
Kræver server.crt og server.key i samme mappe.

Protokol (tekstbaseret, UTF-8, én linje pr. besked afsluttet med \n):
    KOMMANDO [tekst]
Kommandoer:
    ECHO <tekst>     -> sender teksten tilbage
    UPPER <tekst>    -> teksten med store bogstaver
    REVERSE <tekst>  -> teksten baglæns
    COUNT <tekst>    -> antal tegn og ord
    QUIT             -> lukker forbindelsen
Svar:
    OK <resultat>    eller    ERR <fejlbesked>

Kør:  python3 tls_server.py [port]      (standard: 9443)
"""
import socket
import ssl
import sys

HOST = "0.0.0.0"          # lyt på alle netværkskort
DEFAULT_PORT = 9443
MAX_LEN = 1024            # maks. bytes pr. besked (inputvalidering)
CLIENT_TIMEOUT = 15       # sekunder en klient må være stille før vi lukker


def recv_line(conn):
    """Læs bytes indtil \n. Afvis beskeder der er for lange."""
    buf = b""
    while b"\n" not in buf:
        chunk = conn.recv(256)
        if not chunk:                     # klienten lukkede forbindelsen
            return None
        buf += chunk
        if len(buf) > MAX_LEN:
            raise ValueError(f"besked over {MAX_LEN} bytes")
    line, _, _ = buf.partition(b"\n")
    return line


def process(raw):
    """Valider og behandl én besked. Returnerer svarteksten."""
    try:
        text = raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return "ERR ugyldig UTF-8"

    if not text:
        return "ERR tom besked"
    if not text.isprintable():
        return "ERR beskeden indeholder kontroltegn"

    cmd, _, arg = text.partition(" ")
    cmd = cmd.upper()

    if cmd == "QUIT":
        return "OK farvel"
    if cmd not in ("ECHO", "UPPER", "REVERSE", "COUNT"):
        return f"ERR ukendt kommando '{cmd}' (brug ECHO, UPPER, REVERSE, COUNT, QUIT)"
    if not arg:
        return f"ERR {cmd} kræver en tekst"

    if cmd == "ECHO":
        return f"OK {arg}"
    if cmd == "UPPER":
        return f"OK {arg.upper()}"
    if cmd == "REVERSE":
        return f"OK {arg[::-1]}"
    return f"OK {len(arg)} tegn, {len(arg.split())} ord"   # COUNT


def handle_client(conn, addr):
    print(f"[+] Forbindelse fra {addr[0]}:{addr[1]}")
    conn.settimeout(CLIENT_TIMEOUT)
    try:
        while True:
            try:
                raw = recv_line(conn)
            except ValueError as e:
                conn.sendall(f"ERR {e}\n".encode())
                break
            if raw is None:
                print("    klienten lukkede forbindelsen")
                break

            reply = process(raw)
            print(f"    modtog: {raw[:80]!r}  ->  svar: {reply[:80]}")
            conn.sendall((reply + "\n").encode("utf-8"))

            if reply == "OK farvel":
                break
    except socket.timeout:
        print(f"    timeout: ingen data i {CLIENT_TIMEOUT} s")
    except (ConnectionResetError, BrokenPipeError):
        print("    forbindelsen blev afbrudt af klienten")
    finally:
        conn.close()
        print(f"[-] Lukket {addr[0]}:{addr[1]}")


def parse_port(argv):
    if len(argv) < 2:
        return DEFAULT_PORT
    try:
        port = int(argv[1])
    except ValueError:
        sys.exit("Fejl: port skal være et tal")
    if not 1 <= port <= 65535:
        sys.exit("Fejl: port skal være mellem 1 og 65535")
    return port


def main():
    port = parse_port(sys.argv)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        # tillad genstart med det samme uden "Address already in use"
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((HOST, port))
        except OSError as e:
            sys.exit(f"Kan ikke binde til port {port}: {e}")
        srv.listen(5)

        # NYT: TLS-opsætning med serverens certifikat og private nøgle
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certfile="server.crt", keyfile="server.key")
        print(f"TLS-server lytter på {HOST}:{port} (Ctrl+C for at stoppe)")

        try:
            while True:
                raw_conn, addr = srv.accept()
                raw_conn.settimeout(CLIENT_TIMEOUT)
                try:
                    # NYT: TLS-handshake - herefter er al trafik krypteret
                    conn = context.wrap_socket(raw_conn, server_side=True)
                except (ssl.SSLError, OSError) as e:
                    print(f"[!] TLS-handshake fejlede fra {addr[0]}: {e}")
                    raw_conn.close()
                    continue
                print(f"    TLS: {conn.version()}, {conn.cipher()[0]}")
                handle_client(conn, addr)     # én klient ad gangen
        except KeyboardInterrupt:
            print("\nServeren stoppes.")


if __name__ == "__main__":
    main()
