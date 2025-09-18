import socket
import threading
import json
import time

HOST = '127.0.0.1'
PORT = 65432

clients = {}  
client_lock = threading.Lock()

def broadcast(message, sender_socket):
    with client_lock:
        current_clients = list(clients.keys())
    
    for client in current_clients:
        if client != sender_socket:
            try:
                client.send(message)
            except Exception as e:
                print(f"Error sending to client {clients[client]['addr']}: {e}")
                with client_lock:
                    if client in clients:
                        del clients[client]
                try:
                    client.close()
                except:
                    pass

def send_keys_update():
    with client_lock:
        keys = {str(info['addr']): info['public_key'] for client, info in clients.items()}
    
    if keys:
        try:
            keys_json = json.dumps(keys).encode()
            with client_lock:
                current_clients = list(clients.keys())
            
            for client in current_clients:
                try:
                    client.send(keys_json)
                except Exception as e:
                    print(f"Error sending keys to client: {e}")
        except Exception as e:
            print(f"Error creating keys JSON: {e}")

def handle_client(client_socket):
    client_addr = None
    try:
        # Receive public key (first message from client)
        pubkey_data = client_socket.recv(4096).decode()
        client_addr = client_socket.getpeername()
        
        with client_lock:
            clients[client_socket] = {'public_key': pubkey_data, 'addr': client_addr}
        
        print(f"Received public key from {client_addr}")
        send_keys_update()

        while True:
            # Receive messages without length prefix for simplicity
            message = client_socket.recv(8192)
            if not message:
                break
                
            # Check if this is a new public key (when client reconnects)
            try:
                decoded_msg = message.decode()
                if decoded_msg.startswith('-----BEGIN PUBLIC KEY-----'):
                    with client_lock:
                        clients[client_socket]['public_key'] = decoded_msg
                    print(f"Updated public key from {client_addr}")
                    send_keys_update()
                    continue
            except:
                pass
                
            # Broadcast the encrypted message to other clients
            broadcast(message, client_socket)

    except ConnectionAbortedError:
        print(f"Connection aborted by client {client_addr}")
    except ConnectionResetError:
        print(f"Connection reset by client {client_addr}")
    except Exception as e:
        print(f"Error handling client {client_addr}: {e}")

    finally:
        if client_addr:
            print(f"Connection closed {client_addr}")
            with client_lock:
                if client_socket in clients:
                    del clients[client_socket]
            send_keys_update()
        
        try:
            client_socket.close()
        except:
            pass

def start_server():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server.bind((HOST, PORT))
        server.listen()
        print(f"Server started on {HOST}:{PORT}")
        print("Waiting for connections...")

        while True:
            client_socket, addr = server.accept()
            print(f"New connection from {addr}")
            thread = threading.Thread(target=handle_client, args=(client_socket,))
            thread.daemon = True
            thread.start()

    except Exception as e:
        print(f"Server error: {e}")
    finally:
        server.close()

if __name__ == "__main__":
    start_server()