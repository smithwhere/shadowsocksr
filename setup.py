import codecs
from setuptools import setup
from shadowsocks.version import VERSION


with codecs.open('README.rst', encoding='utf-8') as f:
    long_description = f.read()

setup(
    name="shadowsocksr",
    version=VERSION,
    license='Apache-2.0',
    description="ShadowsocksR client and server",
    author='clowwindy',
    author_email='clowwindy42@gmail.com',
    url='https://github.com/smithwhere/shadowsocksr',
    packages=['shadowsocks', 'shadowsocks.crypto', 'shadowsocks.obfsplugin'],
    install_requires=[],
    entry_points="""
    [console_scripts]
    sslocal = shadowsocks.local:main
    ssserver = shadowsocks.server:main
    """,
    classifiers=[
        'Programming Language :: Python :: 2',
        'Programming Language :: Python :: 2.6',
        'Programming Language :: Python :: 2.7',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: Implementation :: CPython',
        'Programming Language :: Python :: Implementation :: PyPy',
        'Topic :: Internet :: Proxy Servers',
    ],
    long_description=long_description,
)
