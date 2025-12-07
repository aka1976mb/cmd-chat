import asyncio
import socket
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
import time
import json # Added for key exchange data
import secrets # For nonces
import hashlib # For key derivation
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.asymmetric.dh import generate_parameters, ParameterWith<ctrl61>DomainParameters, ParameterNumbers
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


console = Console()

class ChatClient:
    def __init__(self, host='127.0.0.1', port=8888):
        self.host = host
        self.port = port
        self.reader = None
        self.writer = None
        self.messages = []
        self.layout = self.make_layout()
        self.shared_key = None # Shared key with server
        self.client_private_key_chat = None # For client-to-client E2EE
        self.client_public_key_chat = None # For client-to-client E2EE
        self.peer_public_keys = {} # Store public keys of other clients {addr: public_key_object}
        self.peer_shared_secrets = {} # Store shared secrets with other clients {addr: shared_secret_bytes}
        self.my_addr = None # To store this client's own address

    def make_layout(self):

    def make_layout(self):
        layout = Layout()
        layout.split(
            Layout(name="header", size=3),
            Layout(ratio=1, name="main"),
            Layout(size=3, name="footer"),
        )
        layout["main"].split_row(Layout(name="side"), Layout(name="body", ratio=2))
        layout["body"].split(Layout(name="content"), Layout(name="input_area", size=3))
        return layout

    def update_layout(self, message_panel, input_text):
        self.layout["header"].update(Panel(Text("Modern Secured CMD Chat", justify="center"), title="[bold blue]Welcome[/bold blue]"))
        
        peer_list = Text("\n")
        if self.peer_public_keys:
            for peer_addr in self.peer_public_keys.keys():
                peer_list.append(f"  - {peer_addr}\n", style="green")
        else:
            peer_list.append("  No other users online\n", style="dim")
        self.layout["side"].update(Panel(peer_list, title="[bold green]Online Peers[/bold green]"))
        
        self.layout["content"].update(message_panel)
        self.layout["footer"].update(Panel(Text(f"Connected to {self.host}:{self.port}", justify="left"), border_style="dim"))
        self.layout["input_area"].update(Panel(f"> (Press Enter to type) {input_text}", title="[bold yellow]Your Message[/bold yellow]"))
        return self.layout

    def _serialize_dh_public_key(self, public_key):
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def _derive_key(self, shared_secret):
        hkdf = HKDF(
            algorithm=hashlib.sha256(),
            length=32, # For AES256
            salt=None, # No salt for simplicity in this prototype, a real app would use a unique salt
            info=b"handshake data",
            backend=default_backend()
        )
        return hkdf.derive(shared_secret)

    def encrypt_message(self, message, encryption_key):
        iv = secrets.token_bytes(12) # GCM recommended IV size
        cipher = Cipher(algorithms.AES(encryption_key), modes.GCM(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(message.encode()) + encryptor.finalize()
        return iv + encryptor.tag + ciphertext

    def decrypt_message(self, encrypted_message, encryption_key):
        iv = encrypted_message[:12]
        tag = encrypted_message[12:28]
        ciphertext = encrypted_message[28:]
        
        cipher = Cipher(algorithms.AES(encryption_key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()
        return decryptor.update(ciphertext) + decryptor.finalize()

    async def receive_messages(self):
        while True:
            try:
                data = await self.reader.readuntil(b'\n')
                message_str = data.decode().strip()

                try:
                    json_data = json.loads(message_str)
                    msg_type = json_data.get("type")

                    if msg_type == "peer_chat_public_key":
                        peer_addr = tuple(eval(json_data["addr"])) # Convert string representation of tuple back to tuple
                        peer_public_key_pem = json_data["public_key"].encode('utf-8')
                        peer_public_key = serialization.load_pem_public_key(peer_public_key_pem)
                        self.peer_public_keys[peer_addr] = peer_public_key
                        
                        if self.client_private_key_chat:
                            peer_shared_secret = self.client_private_key_chat.exchange(peer_public_key)
                            self.peer_shared_secrets[peer_addr] = self._derive_key(peer_shared_secret) # Store derived AES key
                            self.messages.append(Text(f"Established shared secret with peer {peer_addr}", style="italic green"))
                            self.messages.append(Text(f"Established shared secret with peer {peer_addr}", style="italic green"))
                        else:
                            self.messages.append(Text(f"Received peer public key from {peer_addr}, but chat private key not set.", style="bold red"))

                    elif msg_type == "encrypted_message":
                        sender_addr_str = json_data["sender"]
                        recipient_addr_str = json_data["recipient"]
                        encrypted_data_hex = json_data["encrypted_message"]

                        # Convert string representations of addresses back to tuples
                        sender_addr = tuple(eval(sender_addr_str))
                        recipient_addr = tuple(eval(recipient_addr_str))
                        encrypted_data = bytes.fromhex(encrypted_data_hex)

                        if recipient_addr == self.my_addr:
                            if sender_addr in self.peer_shared_secrets:
                                try:
                                    decryption_key = self.peer_shared_secrets[sender_addr]
                                    decrypted_message = self.decrypt_message(encrypted_data, decryption_key).decode()
                                    self.messages.append(Text(f"From {sender_addr}: {decrypted_message.strip()}", style="green"))
                                except Exception as dec_e:
                                    self.messages.append(Text(f"Decryption failed from {sender_addr}: {dec_e}", style="bold red"))
                            else:
                                self.messages.append(Text(f"Received encrypted message from unknown sender {sender_addr}.", style="bold red"))
                        else:
                            # This message was encrypted for another client, but the server sent it to us.
                            # (This scenario implies a server-side broadcast of encrypted messages, which is
                            # not ideal for strict E2EE. For a truly private relay, the server should only
                            # send to the intended recipient. For now, we'll ignore messages not for us.)
                            pass # Or log it if necessary for debugging

                    elif msg_type == "peer_disconnected":
                        peer_addr = tuple(eval(json_data["addr"]))
                        if peer_addr in self.peer_public_keys:
                            del self.peer_public_keys[peer_addr]
                        if peer_addr in self.peer_shared_secrets:
                            del self.peer_shared_secrets[peer_addr]
                        self.messages.append(Text(f"Peer {peer_addr} has disconnected.", style="italic orange"))
                    else:
                        # For now, just print non-chat JSON messages
                        self.messages.append(Text(f"Received unknown JSON: {message_str}", style="italic yellow"))

                except json.JSONDecodeError:
                    # Not JSON, treat as a regular chat message
                    self.messages.append(Text(message_str))

            except (ConnectionResetError, asyncio.CancelledError):
                self.messages.append(Text("Connection lost.", style="bold red"))
                break

    async def send_message(self, sender_addr, recipient_addr, message):
        if recipient_addr not in self.peer_shared_secrets:
            self.messages.append(Text(f"Error: No shared secret with {recipient_addr}. Message not sent.", style="bold red"))
            return

        encryption_key = self.peer_shared_secrets[recipient_addr]
        encrypted_data = self.encrypt_message(message.encode(), encryption_key) # Encode message to bytes here

        payload = {
            "type": "encrypted_message",
            "sender": str(sender_addr),
            "recipient": str(recipient_addr),
            "encrypted_message": encrypted_data.hex() # Send as hex string
        }
        self.writer.write(json.dumps(payload).encode() + b'\n') # Add newline here
        await self.writer.drain()
        self.messages.append(Text(f"You to {recipient_addr}: {message.strip()}", style="bold cyan"))

    async def handle_user_input(self):
        current_input = ""
        while True:
            # This is a simplified input handler.
            # In a real app, you'd use a library that supports async input.
            # For this prototype, we'll use a blocking call in an executor.
            loop = asyncio.get_event_loop()
            key = await loop.run_in_executor(None, console.input, "")
            
            # This part is illustrative; direct key capture is complex in a cross-platform way.
            # We'll simulate by reading a full line on enter.
            # The prompt for console.input will not be shown due to the live display.
            # A better approach would be `aioconsole` or similar.
            
            # For this example, let's just get a full line of input for simplicity
            message_to_send = await loop.run_in_executor(None, input, "> ")
            if message_to_send:
                await self.send_message(message_to_send + '\n')


    async def start(self):
        try:
            self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
            self.my_addr = self.writer.get_extra_info('sockname')
            self.messages.append(Text(f"Connected as {self.my_addr}", style="bold green"))

        except ConnectionRefusedError:
            console.print(f"[bold red]Connection refused. Is the server running at {self.host}:{self.port}?[/bold red]")
            return

        with Live(self.update_layout(Panel(Text("Connecting...")), ""), screen=True, redirect_stderr=False, refresh_per_second=4) as live:
            # --- Diffie-Hellman Key Exchange ---
            live.update(self.update_layout(Panel(Text("Performing DH Key Exchange..."), title="[bold blue]Security Setup[/bold blue]"), ""))
            
            try:
                # 1. Receive DH parameters and server's public key
                dh_exchange_data_raw = await self.reader.readuntil(b'\n')
                dh_exchange_data = json.loads(dh_exchange_data_raw.decode('utf-8'))

                if dh_exchange_data.get("type") != "dh_exchange":
                    raise ValueError("Expected DH exchange data from server.")
                
                server_dh_params_pem = dh_exchange_data["parameters"].encode('utf-8')
                server_public_key_pem = dh_exchange_data["server_public_key"].encode('utf-8')

                dh_parameters = serialization.load_pem_parameters(server_dh_params_pem)
                server_public_key = serialization.load_pem_public_key(server_public_key_pem)

                # 2. Generate client's DH private/public key pair
                client_private_key = dh_parameters.generate_private_key()
                client_public_key = client_private_key.public_key()

                # 3. Derive shared secret
                self.shared_key = client_private_key.exchange(server_public_key)
                
                # 4. Send client's public key to server
                client_public_key_serialized = self._serialize_dh_public_key(client_public_key)
                client_public_key_payload = {
                    "type": "client_public_key",
                    "public_key": client_public_key_serialized.decode('utf-8')
                }
                self.writer.write(json.dumps(client_public_key_payload).encode('utf-8') + b'\n')
                await self.writer.drain()

                # 5. Receive confirmation from server
                dh_confirmation_raw = await self.reader.readuntil(b'\n')
                dh_confirmation = json.loads(dh_confirmation_raw.decode('utf-8'))
                if dh_confirmation.get("type") != "dh_complete":
                    raise ValueError("DH exchange confirmation failed.")
                
                live.update(self.update_layout(Panel(Text("DH Key Exchange Complete!"), title="[bold green]Security Established[/bold green]"), ""))
                self.messages.append(Text("Secure connection established with server.", style="bold green"))
                
                # --- Client-to-client E2EE setup ---
                # Generate client's ephemeral DH key pair for chat
                self.client_private_key_chat = dh_parameters.generate_private_key()
                self.client_public_key_chat = self.client_private_key_chat.public_key()

                # Send client's chat public key to server
                client_chat_public_key_serialized = self._serialize_dh_public_key(self.client_public_key_chat)
                client_chat_public_key_payload = {
                    "type": "client_chat_public_key",
                    "public_key": client_chat_public_key_serialized.decode('utf-8')
                }
                self.writer.write(json.dumps(client_chat_public_key_payload).encode('utf-8') + b'\n')
                await self.writer.drain()
                self.messages.append(Text("Sent chat public key to server.", style="bold green"))
                # --- End Client-to-client E2EE setup ---

                receive_task = asyncio.create_task(self.receive_messages())
                
                # Simplified input loop
                loop = asyncio.get_event_loop()
                while True:
                    message_panel = Panel(
                        "\n".join(str(msg) for msg in self.messages[-20:]),
                        title="[bold green]Chat Room[/bold green]",
                        border_style="green"
                    )
                    live.update(self.update_layout(message_panel, ""))

                    # User input handling
                    try:
                        input_task = loop.run_in_executor(None, lambda: input("> "))
                        done, pending = await asyncio.wait([input_task], timeout=0.1)
                        
                        if done:
                            message_to_send = done.pop().result()
                            if message_to_send:
                                # Attempt to send to all known peers
                                if not self.peer_shared_secrets:
                                    self.messages.append(Text("No peers connected for E2EE chat.", style="bold red"))
                                else:
                                    for peer_addr in list(self.peer_shared_secrets.keys()): # Use list to avoid issues if dict changes during iteration
                                        await self.send_message(self.my_addr, peer_addr, message_to_send) # Pass raw message
                            if message_to_send.lower() == 'quit':
                                break
                    except EOFError: # Happens if input stream is closed
                        break
                
                receive_task.cancel()
                self.writer.close()
                await self.writer.wait_closed()

            except Exception as e:
                self.messages.append(Text(f"Error during DH exchange: {e}", style="bold red"))
                live.update(self.update_layout(Panel(Text(f"Error: {e}"), title="[bold red]Connection Error[/bold red]"), ""))
                console.print(f"[bold red]Error during DH exchange: {e}[/bold red]")
                if self.writer:
                    self.writer.close()
                    await self.writer.wait_closed()
                


if __name__ == "__main__":
    client = ChatClient()
    try:
        asyncio.run(client.start())
    except KeyboardInterrupt:
        console.print("\n[bold orange]Client shutting down.[/bold orange]")
