# setup.py
import os
from setuptools import setup

# Read the contents of README file
this_directory = os.path.abspath(os.path.dirname(__file__))
with open(os.path.join(this_directory, 'README.md'), encoding='utf-8') as f:
    long_description = f.read()

# Read version from _version.py without importing
version = {}
with open(os.path.join(this_directory, 'src', 'securepy', '_version.py')) as fp:
    exec(fp.read(), version)

setup(
    name='securepy',
    version=version['__version__'],
    description='Comprehensive security validation library for Python applications',
    long_description=long_description,
    long_description_content_type='text/markdown',
    author='Skye',
    author_email='swskye17@gmail.com',
    url='https://github.com/skye-cyber/securepy',
    project_urls={
        'Documentation': 'https://github.com/skye-cyber/securepy#readme',
        'Changelog': 'https://github.com/skye-cyber/securepy/blob/main/CHANGELOG.md',
        'Issues': 'https://github.com/skye-cyber/securepy/issues',
    },
    package_dir={'': 'src'},
    packages=[
        'securepy',
        'securepy.validators',
        'securepy.exceptions',
    ],
    package_data={
        'securepy': ['py.typed'],
    },
    python_requires='>=3.8',
    install_requires=[
        'typing-extensions>=4.0.0; python_version < "3.10"',
    ],
    extras_require={
        'html': ['bleach>=5.0.0'],
        'test': [
            'pytest>=7.0.0',
            'pytest-cov>=3.0.0',
            'pytest-benchmark>=4.0.0',
            'hypothesis>=6.0.0',
            'bandit>=1.7.0',
        ],
        'dev': [
            'securepy[test,html]',
            'mypy>=0.990',
            'black>=22.0.0',
            'isort>=5.10.0',
            'flake8>=4.0.0',
            'pre-commit>=2.20.0',
            'tox>=4.0.0',
        ],
    },
    classifiers=[
        'Development Status :: 4 - Beta',
        'Intended Audience :: Developers',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
        'Topic :: Security',
        'Topic :: Software Development :: Libraries',
        'Typing :: Typed',
    ],
    keywords=[
        'security',
        'validation',
        'sanitization',
        'injection',
        'path-traversal',
        'xss',
        'sqli',
    ],
    license='MIT',
    zip_safe=False,
)

