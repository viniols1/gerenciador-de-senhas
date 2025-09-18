import os
import json
import base64
import getpass
from typing import Dict
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

VAULT_FILE = "vault.bin"
SALT_FILE = "vault.salt"
ITERATIONS = 200_000
SALT_BYTES = 16


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_bytes(path: str, data: bytes) -> None:
    with open(path, "wb") as f:
        f.write(data)


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Senha-mestra vazia não é permitida.")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                     salt=salt, iterations=ITERATIONS)
    raw = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(raw)  # formato que o Fernet espera


def _encrypt_dict(payload: Dict, key: bytes) -> bytes:
    data = json.dumps(payload, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")
    return Fernet(key).encrypt(data)


def _decrypt_to_dict(token: bytes, key: bytes) -> Dict:
    return json.loads(Fernet(key).decrypt(token).decode("utf-8"))


def save_vault(vault: Dict, key: bytes) -> None:
    _write_bytes(VAULT_FILE, _encrypt_dict(vault, key))


def load_or_init_vault() -> (Dict, bytes):
    """
    - Se não existir SALT/VAULT: onboarding -> cria salt, pede senha-mestra, grava cofre vazio.
    - Se existir: pede senha-mestra e abre.
    """
    if not os.path.exists(SALT_FILE) or not os.path.exists(VAULT_FILE):

        from os import urandom
        salt = urandom(SALT_BYTES)
        _write_bytes(SALT_FILE, salt)
        pw1 = getpass.getpass("Defina a senha-mestra: ")
        pw2 = getpass.getpass("Confirme a senha-mestra: ")
        if pw1 != pw2:
            raise SystemExit("Senhas não conferem.")
        key = _derive_key(pw1, salt)
        vault = {"data": {}}
        save_vault(vault, key)
        print(">> Cofre inicializado.")
        return vault, key
    else:
        salt = _read_bytes(SALT_FILE)
        pw = getpass.getpass("Senha-mestra: ")
        key = _derive_key(pw, salt)
        try:
            vault = _decrypt_to_dict(_read_bytes(VAULT_FILE), key)
        except InvalidToken:
            raise SystemExit("Senha-mestra inválida.")
        if "data" not in vault:
            vault = {"data": {}}
        return vault, key


def add_entry(vault: Dict) -> None:
    svc = input("Serviço: ").strip()
    user = input("Usuário: ").strip()
    pwd = getpass.getpass("Senha: ")
    vault["data"][svc] = {"user": user, "password": pwd}
    print(">> Credencial registrada (não esqueça de [4] Salvar).")


def list_services(vault: Dict) -> None:
    if not vault["data"]:
        print(">> Nenhum serviço cadastrado.")
        return
    print("Serviços:")
    for s in sorted(vault["data"].keys()):
        print("-", s)


def show_password(vault: Dict) -> None:
    svc = input("Serviço: ").strip()
    e = vault["data"].get(svc)
    if not e:
        print(">> Serviço não encontrado.")
        return
    print("Usuário:", e["user"])
    print("Senha  :", e["password"])


def change_master(vault: Dict, old_key: bytes) -> bytes:
    """Troca a senha-mestra: gera novo salt, deriva nova chave e regrava o vault."""
    from os import urandom
    new1 = getpass.getpass("Nova senha-mestra: ")
    new2 = getpass.getpass("Confirme a nova senha-mestra: ")
    if new1 != new2:
        print(">> Senhas não conferem.")
        return old_key
    new_salt = urandom(SALT_BYTES)
    _write_bytes(SALT_FILE, new_salt)
    new_key = _derive_key(new1, new_salt)
    save_vault(vault, new_key)
    print(">> Senha-mestra alterada e cofre recriptografado.")
    return new_key


def main() -> None:
    vault, key = load_or_init_vault()
    while True:
        print("\n[1] Adicionar senha")
        print("[2] Listar serviços")
        print("[3] Mostrar senha")
        print("[4] Salvar cofre")
        print("[5] Trocar senha-mestra")
        print("[0] Sair")
        choice = input("Escolha: ").strip()
        if choice == "1":
            add_entry(vault)
        elif choice == "2":
            list_services(vault)
        elif choice == "3":
            show_password(vault)
        elif choice == "4":
            save_vault(vault, key)
            print(">> Cofre salvo.")
        elif choice == "5":
            key = change_master(vault, key)
        elif choice == "0":
            save_vault(vault, key)
            print(">> Saindo. Dados seguros.")
            break
        else:
            print(">> Opção inválida.")


if __name__ == "__main__":
    main()
