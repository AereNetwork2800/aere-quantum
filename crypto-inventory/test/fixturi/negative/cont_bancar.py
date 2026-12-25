# Clase locale cu aceleasi nume ca ale bibliotecilor: nimic criptografic, deci nicio gasire (0.5.0).
from banca.conturi import Account, Keypair, SigningKey


def deschide(client):
    cont = Account.create(client)
    pereche = Keypair(client, cont)
    cont.sign_message("bun venit")
    return SigningKey(pereche)
