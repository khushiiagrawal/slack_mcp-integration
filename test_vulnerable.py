#!/usr/bin/env python3
"""
Test file with intentional security vulnerabilities for testing
"""

import os
import subprocess
import pickle

# SQL Injection vulnerability
def unsafe_query(user_input):
    query = f"SELECT * FROM users WHERE name = '{user_input}'"
    return query

# Command injection vulnerability  
def unsafe_command(user_input):
    os.system(f"echo {user_input}")

# Pickle deserialization vulnerability
def unsafe_pickle(data):
    return pickle.loads(data)

# Hard-coded password
PASSWORD = "admin123"
API_KEY = "sk-1234567890abcdef"

# Weak random number generation
import random
def weak_token():
    return str(random.randint(1000, 9999))

if __name__ == "__main__":
    # Unsafe eval
    user_code = input("Enter code: ")
    eval(user_code)
