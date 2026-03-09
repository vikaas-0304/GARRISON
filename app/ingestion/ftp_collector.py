from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer
from pyftpdlib.authorizers import DummyAuthorizer
from app.ingestion.file_watcher import process_log_line
import os


UPLOAD_DIR = "./ftp_logs"


def start_ftp_server():

    if not os.path.exists(UPLOAD_DIR):
        os.makedirs(UPLOAD_DIR)

    authorizer = DummyAuthorizer()
    authorizer.add_user("sensor", "sensor123", UPLOAD_DIR, perm="elradfmw")

    handler = FTPHandler
    handler.authorizer = authorizer

    server = FTPServer(("0.0.0.0", 2121), handler)

    print("[+] FTP log collector running on port 2121")

    server.serve_forever()