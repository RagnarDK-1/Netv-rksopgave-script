#!/usr/bin/env python3
"""
Simpel TCP-klient (opgave 1.6).

Kør:
    python3 client.py <server-ip> <port> "UPPER hej med dig"   # én besked
    python3 client.py <server-ip> <port>                       # interaktiv
Eksempel:
    python3 client.py 10.77.0.20 9000 "REVERSE hej"
"""
import ipaddress
import socket
import sys

MAX_LEN = 1024     # samme grænse som serveren
TIMEOUT = 5        # sekunder til at forbinde og vente på svar


def validate_args(argv):
    if len(argv) < 3:
        sys.exit(__doc__)

    try:
        host = str(ipaddress.ip_address(argv[1]))
    except ValueError:
        sys.exit(f"Fejl: '{argv[1]}' er ikke en gyldig IP-adresse")

    try:
        port = int(argv[2])
    except ValueError:
        sys.exit("Fejl: port skal være et tal")
    if not 1 <= port <= 65535:
        sys.exit("Fejl: port skal være mellem 1 og 65535")

    message = argv[3] if len(argv) > 3 else None
    return host, port, message


def validate_message(msg):
    """Returnerer en fejltekst, eller None hvis beskeden er gyldig."""
    if not msg.strip():
        return "beskeden er tom"
    if "\n" in msg or "\r" in msg:
        return "beskeden må ikke indeholde linjeskift"
    if len(msg.encode("utf-8")) > MAX_LEN - 1:
        return f"beskeden er over {MAX_LEN - 1} bytes"
    return None


def recv_line(sock):
    buf = b""
    while b"\n" not in buf:
        chunk = sock.recv(256)
        if not chunk:
            raise ConnectionError("serveren lukkede forbindelsen")
        buf += chunk
        if len(buf) > MAX_LEN * 2:
            raise ValueError("svaret fra serveren er for langt")
    return buf.partition(b"\n")[0].decode("utf-8", errors="replace")


def send_and_receive(sock, msg):
    sock.sendall((msg + "\n").encode("utf-8"))
    return recv_line(sock)


def main():
    host, port, message = validate_args(sys.argv)
    if message is not None and (err := validate_message(message)):
        sys.exit(f"Fejl: {err}")          # afvis før vi overhovedet forbinder

    try:
        with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
            sock.settimeout(TIMEOUT)
            print(f"Forbundet til {host}:{port}")

            if message is not None:                      # én besked
                print("Svar:", send_and_receive(sock, message))
                return

            # interaktiv tilstand
            print("Skriv fx: UPPER hej  |  REVERSE hej  |  COUNT hej med dig  |  QUIT")
            while True:
                try:
                    msg = input("> ")
                except (EOFError, KeyboardInterrupt):
                    msg = "QUIT"
                err = validate_message(msg)
                if err:
                    print(f"Fejl: {err}")
                    continue
                reply = send_and_receive(sock, msg)
                print("Svar:", reply)
                if msg.strip().upper() == "QUIT":
                    break

    except ConnectionRefusedError:
        sys.exit(f"Fejl: forbindelsen blev afvist – kører serveren på {host}:{port}?")
    except socket.timeout:
        sys.exit(f"Fejl: timeout efter {TIMEOUT} s – serveren svarer ikke")
    except (ConnectionError, ValueError) as e:
        sys.exit(f"Fejl: {e}")
    except OSError as e:
        sys.exit(f"Netværksfejl: {e}")


if __name__ == "__main__":
    main()
