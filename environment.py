import json
import security
from security import PRIVATE, PUBLIC
import socket
import struct

KILLCODE = bytes([0xff])
CONFIRMCODE = bytes([0xfe])

class Environment:
    def __init__(self, master_key: bytes, sig: tuple, contacts_path="./contacts.keys"):
        self.master_key = master_key
        self.contacts_path = contacts_path
        self.sig = sig

    
    # creates a new key file
    def create_key_file(self, key_name: str):
        with open("".join([key_name, '.key']), "wb") as f:
            f.write(self.master_key)
    
    # creates cert files with name
    def create_cert_files(self, name: str):
        certs = security.generate_key_pair_bytes()
        with open(name + ".priv", "wb") as f:
            f.write(certs[0])

        with open(name + ".pub", "wb") as f:
            f.write(certs[1])     
        
    
    # assembles a packet a received packet
    def _receive_packet(self, conn: socket.socket) -> bytes:

        response = b''
        response_len = 0

        packet_length_bytes = conn.recv(4)
        packet_length = struct.unpack('>I', packet_length_bytes)[0]

        while response_len < packet_length:
            packet_chunk = conn.recv(packet_length - response_len)
            if not packet_chunk:
                break
            response += packet_chunk
            response_len = len(response)
        return response
    
    # send a packet and its length
    def _send_packet(self, conn: socket.socket, data: bytes):
        conn.sendall(struct.pack('>I', len(data)))
        conn.sendall(data)


    # SERVER LOGIC

    def establish_connection_server(self, port, host):

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, port))
            s.listen(1)
            conn, addr = s.accept()

            with conn:
                print(f"Connection from {addr}")
                

                response = self._receive_packet(conn) 

                decoded_response = response.decode('utf-8')
            
                print(decoded_response)
                
                confirm = input("trust this connection (y/n) : ")
                if confirm.lower() != 'y':
                    response_code = security.rsa_encrypt(KILLCODE, response)
                    self._send_packet(conn, response_code)
                    return
                
                # send AES key
                aes_key = security.r_bytes(16)
                encrypted_response_init = security.rsa_encrypt(aes_key, response)
                self._send_packet(conn, encrypted_response_init)

                # confirm aes
                confrim_client_encrypted = self._receive_packet(conn)
                confirm_client = security.aes_cbc_decrypt(confrim_client_encrypted, aes_key)

                if confirm_client != CONFIRMCODE and len(confirm_client) == 1:
                    self._send_packet(conn, security.rsa_encrypt(KILLCODE, response))
                    print("shared key could not be established")
                    return
                
                try:
                    server_message = input(">>> ")

                    while server_message != "exit":

                        server_message_encrypt = security.aes_cbc_encrypt(server_message.encode('utf-8'), aes_key)
                        server_message_mac = security.generate_mac(aes_key, server_message_encrypt)
                        self._send_packet(conn, server_message_encrypt + server_message_mac)

                        client_message_data = self._receive_packet(conn)
                        client_message_mac = client_message_data[-32:]
                        client_message_encrypted = client_message_data[:-32]
                        
                        if not security.is_valid_mac(aes_key, client_message_encrypted, client_message_mac):
                            print("message has been tampered with closing connection")
                            raise ValueError("tampered message")
                        
                        clinet_message = security.aes_cbc_decrypt(client_message_encrypted, aes_key)

                        if clinet_message == KILLCODE and len(clinet_message) == 1:
                            print("server closed the connection")
                            return
                        
                        print("[CLIENT] : " + clinet_message.decode('utf-8'))

                        server_message = input(">>> ")
                    
                    if server_message == "exit":
                        raise ValueError("connection closed")

                except Exception as e:

                    killcode_encrypt = security.aes_cbc_encrypt(KILLCODE, aes_key)
                    killcode_mac = security.generate_mac(aes_key, killcode_encrypt)
                    self._send_packet(conn, killcode_encrypt + killcode_mac)
                    return

                
                
      

    # CLIENT LOGIC

    def establish_connection_client(self, host, port):

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:

            s.connect((host, port))

            self._send_packet(s, self.sig[PUBLIC])
            response_encrypted = self._receive_packet(s)
            response = security.rsa_decrypt(response_encrypted, self.sig[PRIVATE])

            if response == KILLCODE and len(response) == 1:
                print('user denied the connection')
                return
            
            # confirm aes
            aes_key = response
            aes_result = security.aes_cbc_encrypt(CONFIRMCODE, aes_key)
            self._send_packet(s, aes_result)

            server_message = self._receive_packet(s)

            try:
                # if you can get anything decrypted here sever cant confrim
                rsa_data = security.rsa_decrypt(server_message, self.sig[PRIVATE])
                print("shared key could not be established") 
                return
            except Exception as e:
                print("shared key established")

            try:
                while True:
                    server_message_mac = server_message[-32:]
                    server_message_encrypted = server_message[:-32]

                    if not security.is_valid_mac(aes_key, server_message_encrypted, server_message_mac):
                        print("message has been tampered with closing connection")
                        raise ValueError("tampered message")
                    
                    server_message_data = security.aes_cbc_decrypt(server_message_encrypted, aes_key)

                    if server_message_data == KILLCODE and len(server_message_data) == 1:
                        print("server closed the connection")
                        return

                    print("[SERVER] : " + server_message_data.decode('utf-8'))

                    message = input(">>> ")

                    if message == "exit":
                        raise ValueError("connection closed")

                    client_message_encrypt = security.aes_cbc_encrypt(message.encode('utf-8'), aes_key)
                    client_message_mac = security.generate_mac(aes_key, client_message_encrypt)
                    self._send_packet(s, client_message_encrypt + client_message_mac)



                    server_message = self._receive_packet(s)
            except Exception as e:
                killcode_encrypt = security.aes_cbc_encrypt(KILLCODE, aes_key)
                killcode_mac = security.generate_mac(aes_key, killcode_encrypt)
                self._send_packet(s, killcode_encrypt + killcode_mac)
                return



            

                

                    
                    

                        

                        



                        
                        
                        
                    
                    


