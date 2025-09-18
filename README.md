# Gerenciador de Senhas (Python)

Projeto simples em **Python** para gerenciar senhas de forma **local e criptografada**.  
O acesso é feito por meio de uma **senha-mestra**, que gera a chave para proteger os dados.

## Tecnologias
- Python 3.10+
- Biblioteca [cryptography](https://pypi.org/project/cryptography/)

## Funcionalidades
- Definir uma senha-mestra para proteger o cofre.
- Adicionar credenciais (serviço, usuário, senha).
- Listar serviços cadastrados.
- Mostrar usuário e senha de um serviço.
- Alterar a senha-mestra.
- Dados armazenados em `vault.bin` (criptografado).

## Como rodar o projeto
Clone o repositório:
git clone https://github.com/seu-usuario/gerenciador-de-senhas.git
cd gerenciador-de-senhas

## Crie e ative o ambiente virtual: 
python -m venv .venv
.\.venv\Scripts\Activate.ps1   # Windows PowerShell

## Instale a dependência:
pip install -r requirements.txt

## Execulte o programa: 
python password_manager.py

# Observações
Arquivos sensíveis (vault.bin, vault.salt, .venv/) estão no .gitignore e não vão para o GitHub.

Este projeto é para fins educacionais. Não substitui um gerenciador de senhas profissional.
