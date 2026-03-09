import os
import time
from app.ingestion.file_watcher import process_log_line

USB_PATH = "/media"


def scan_usb_logs():

    while True:

        for root, dirs, files in os.walk(USB_PATH):

            for file in files:

                if file.endswith(".log"):

                    path = os.path.join(root, file)

                    try:

                        with open(path) as f:

                            lines = f.readlines()

                            for line in lines:
                                process_log_line(line.strip())

                    except:
                        pass

        time.sleep(30)