# Secure Messeger
Secure Messenger is a hybrid encryption messenger created as a proof of concept to refresh my knowledge of cryptography and Python.

## How it works
Two users run the program, one enters client mode and another enters server mode. The client will send a public RSA key to the server for confirmation. If successful, an AES key will be sent back to the client. The client will then confirm the AES key with the server to acknowledge that it is aware of the new AES key. The server will then send back a server user's message, encrypted and MACed to ensure the message has not been altered over the wire. From this point forward, the client will do the same and so on until either the client or server is done communicating.

## How to run
```
python3 venv venv
source venv/bin/activate
pip install -r requirments.txt
```
You can either run the program directly using ``` python3 secure_messeger.py``` or by using the provided shell scripts ```sh user1.sh``` and ```sh user2.sh``` and the provided example keys

## Retrospective
If I were to create this program again, I would use a different AES mode instead of CBC. While AES-CBC is secure, AES-GCM would be a more secure method, as additional data is required along with the IV that AES-CBC uses. Additionally, I would make a fake cert authority so the client can confirm the server's identity before communication, and vice versa, instead of the server blindly trusting the client's RSA public key.