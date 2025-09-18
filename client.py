import customtkinter as ctk
import pygame
import socket
import threading
import json
from crypto_utils import generate_keys, encrypt_message, decrypt_message, serialize_public_key
from cryptography.hazmat.primitives import serialization

HOST = '127.0.0.1'
PORT = 65432

private_key, public_key = generate_keys()

class ChatClient(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        ctk.set_appearance_mode("dark")
        self.title("Secure Chat by EsraaCodes 💬")
        self.geometry("550x650")
        self.configure(fg_color="#121212")

        # ===== Header =====
        self.header = ctk.CTkLabel(self, text="🔐 Secure Chat", font=("Arial", 18, "bold"), text_color="#8e44ad")
        self.header.pack(pady=(10, 5))
        
        # Status label for connection info
        self.status_label = ctk.CTkLabel(self, text="Connecting...", text_color="yellow")
        self.status_label.pack(pady=(0, 10))

        # ===== Scrollable Frame for Chat =====
        self.chat_frame = ctk.CTkScrollableFrame(self, width=520, height=460, fg_color="#121212")
        self.chat_frame.pack(pady=(0, 10))
        self.chat_frame.grid_columnconfigure(0, weight=1)
        self.chat_frame.grid_columnconfigure(1, weight=1)

        self.message_widgets = []

        # ===== Message Input & Send Button =====
        self.bottom_frame = ctk.CTkFrame(self, fg_color="#1e1e1e")
        self.bottom_frame.pack(fill='x', padx=10, pady=5)

        self.msg_entry = ctk.CTkEntry(self.bottom_frame, width=400, placeholder_text="Type your message...")
        self.msg_entry.pack(side='left', padx=(10, 5), pady=10)
        self.msg_entry.bind("<Return>", lambda event: self.send_message())

        self.send_button = ctk.CTkButton(self.bottom_frame, text="Send", command=self.send_message, fg_color="#8e44ad", hover_color="#732d91")
        self.send_button.pack(side='left', padx=5, pady=10)

        self.clients_public_keys = {}
        self.running = True

        # Initialize pygame mixer
        try:
            pygame.mixer.init()
        except:
            pass

        # Connect to server
        self.connect_to_server()

    def connect_to_server(self):
        try:
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((HOST, PORT))
            self.status_label.configure(text="Connected! Waiting for keys...", text_color="green")
            
            # Send public key to server
            serialized_pub = serialize_public_key(public_key)
            self.client_socket.send(serialized_pub.encode())
            self.add_message_bubble("Connected to server. Public key sent.", sender='system')

            # Start receiving messages
            self.receive_thread = threading.Thread(target=self.receive_messages)
            self.receive_thread.daemon = True
            self.receive_thread.start()
            
        except Exception as e:
            self.status_label.configure(text=f"Connection failed: {e}", text_color="red")
            self.add_message_bubble(f"Failed to connect: {e}", sender='system')

    def send_message(self):
        message = self.msg_entry.get()
        if message.strip() == "":
            return

        if not self.clients_public_keys:
            self.add_message_bubble("No other clients connected yet.", sender='system')
            return

        try:
            encrypted_msg = None
            for addr, pub_key in self.clients_public_keys.items():
                encrypted_msg = encrypt_message(pub_key, message)
                self.client_socket.send(encrypted_msg)
            
            if encrypted_msg:
                self.add_message_bubble(message, sender='me')
                self.play_send_sound()
                self.msg_entry.delete(0, 'end')
            
        except Exception as e:
            self.add_message_bubble(f"Error sending message: {e}", sender='system')

    def receive_messages(self):
        while self.running:
            try:
                data = self.client_socket.recv(8192)
                if not data:
                    break

                try:
                    # Try to decrypt as message
                    decrypted_msg = decrypt_message(private_key, data)
                    self.add_message_bubble(decrypted_msg, sender='other')
                    
                except Exception:
                    try:
                        # Try to parse as JSON (public keys)
                        keys_dict = json.loads(data.decode())
                        self.update_clients_public_keys(keys_dict)
                    except:
                        # If neither works, show as raw data
                        self.add_message_bubble(f"Received data: {data[:50]}...", sender='system')
                        
            except ConnectionAbortedError:
                break
            except ConnectionResetError:
                self.add_message_bubble("Connection lost with server", sender='system')
                break
            except Exception as e:
                if self.running:
                    self.add_message_bubble(f"Error: {e}", sender='system')
                break

    def update_clients_public_keys(self, keys_dict):
        self.clients_public_keys.clear()
        my_addr = str(self.client_socket.getsockname())
        
        for addr, key_str in keys_dict.items():
            if addr != my_addr:
                try:
                    pub_key = serialization.load_pem_public_key(key_str.encode())
                    self.clients_public_keys[addr] = pub_key
                except Exception as e:
                    self.add_message_bubble(f"Error loading key: {e}", sender='system')
        
        client_count = len(self.clients_public_keys)
        self.status_label.configure(text=f"Connected! {client_count} other client(s) online")
        self.add_message_bubble(f"[Keys updated - {client_count} clients connected]", sender='system')

    def add_message_bubble(self, text, sender='other'):
        color = "#2c2c2c"
        column = 0
        sticky_value = 'w'

        if sender == 'me':
            color = "#8e44ad"
            column = 1
            sticky_value = 'e'
        elif sender == 'system':
            color = "#1e1e1e"
            column = 0
            sticky_value = 'ew'

        bubble = ctk.CTkFrame(self.chat_frame, fg_color=color, corner_radius=15)
        label = ctk.CTkLabel(bubble, text=text, text_color="#ffffff", font=("Arial", 13), wraplength=300, justify='left')
        label.pack(padx=10, pady=5)

        bubble.grid(row=len(self.message_widgets), column=column, sticky=sticky_value, padx=10, pady=5)
        self.message_widgets.append(bubble)

        self.chat_frame.update_idletasks()
        self.chat_frame._parent_canvas.yview_moveto(1.0)

    def play_send_sound(self):
        try:
            pygame.mixer.music.load("send_sound.mp3")
            pygame.mixer.music.play()
        except:
            pass

    def on_closing(self):
        self.running = False
        try:
            self.client_socket.close()
        except:
            pass
        self.destroy()

if __name__ == "__main__":
    app = ChatClient()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()