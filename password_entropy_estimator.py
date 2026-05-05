#!/usr/bin/env python3
"""
Password Entropy Calculator

Copyright (c) 2026 Eric Dey. All rights reserved.

This script prompts for a password and estimates the strength based on the
theoretical maximum entropy and adjusted entropy estimates. It assumes the
password is composed of 7-bit ASCII characters from a US QWERTY keyboard.
"""

import getpass
import math
import string


def get_symbol_sets() -> dict[str, str]:
    """
    Return the symbol sets that can be typed on a standard QWERTY keyboard.
    """
    return {
        'hexadecimal_lower': '0123456789abcdef',
        'hexadecimal_upper': '0123456789ABCDEF',
        'lowercase': string.ascii_lowercase,
        'uppercase': string.ascii_uppercase,
        'digits': string.digits,
        'special': string.punctuation + ' '
    }


def is_hexadecimal(password: str) -> str | None:
    """
    Detect if the password appears to be hexadecimal.
    
    Rules:
    - The letter case must be uniform (all upper or all lower)
    - Must contain both letters and digits
    - Cannot have non-hex characters
    
    Returns:
        str 'lower' if lowercase hex, 'upper' if uppercase hex, None if not hex
    """
    has_digits = False
    has_lower_hex_letters = False
    has_upper_hex_letters = False
    has_nonhex_chars = False
    
    hex_lower_letters = set('abcdef')
    hex_upper_letters = set('ABCDEF')
    digits = set('0123456789')
    
    for char in password:
        if char in digits:
            has_digits = True
        elif char in hex_lower_letters:
            has_lower_hex_letters = True
        elif char in hex_upper_letters:
            has_upper_hex_letters = True
        else:
            has_nonhex_chars = True
            break
    
    # If there are non-hex characters, it's not hexadecimal
    if has_nonhex_chars:
        return None
    
    # Must have both letters and digits
    if not has_digits:
        return None
    
    # Check case consistency
    if has_lower_hex_letters and has_upper_hex_letters:
        # Mixed case hex letters - not hexadecimal
        return None
    elif has_lower_hex_letters:
        # All hex letters are lowercase
        return 'lower'
    elif has_upper_hex_letters:
        # All hex letters are uppercase
        return 'upper'
    else:
        # No letters at all (only digits) - not hexadecimal
        return None


def detect_symbol_space(password: str) -> tuple[int, dict]:
    """
    Detect which symbol sets are used in the password.
    
    Returns tuple of:
        int: The total size of the symbol space used
        dict: Dictionary showing which symbol sets were detected
    """
    symbol_sets = get_symbol_sets()
    
    # First check if it's hexadecimal
    hex_type = is_hexadecimal(password)
    
    if hex_type == 'lower':
        return 16, {
            'hexadecimal_lower': True,
            'hexadecimal_upper': False,
            'lowercase': False,
            'uppercase': False,
            'digits': False,
            'special': False
        }
    elif hex_type == 'upper':
        return 16, {
            'hexadecimal_lower': False,
            'hexadecimal_upper': True,
            'lowercase': False,
            'uppercase': False,
            'digits': False,
            'special': False
        }
    
    # Not hexadecimal, detect normal symbol sets
    detected = {
        'hexadecimal_lower': False,
        'hexadecimal_upper': False,
        'lowercase': False,
        'uppercase': False,
        'digits': False,
        'special': False
    }
    
    for symbol in password:
        if symbol in symbol_sets['lowercase']:
            detected['lowercase'] = True
        elif symbol in symbol_sets['uppercase']:
            detected['uppercase'] = True
        elif symbol in symbol_sets['digits']:
            detected['digits'] = True
        elif symbol in symbol_sets['special']:
            detected['special'] = True
    
    # Calculate total symbol space size
    space_size = 0
    if detected['lowercase']:
        space_size += len(symbol_sets['lowercase'])
    if detected['uppercase']:
        space_size += len(symbol_sets['uppercase'])
    if detected['digits']:
        space_size += len(symbol_sets['digits'])
    if detected['special']:
        space_size += len(symbol_sets['special'])
    
    return space_size, detected


def entropy_theoretical(password: str) -> tuple[float, int, dict]:
    """
    Calculate the theoretical entropy of a password in bits.
    
    Entropy = log2(symbol_space_size^password_length)
            = password_length * log2(symbol_space_size)
    
    Returns:
        float: Entropy max in bits
        int: Symbol space size
        dict: Detected symbol sets
    """
    if not password:
        return 0.0, 0, {}
    
    space_size, detected = detect_symbol_space(password)
    
    if space_size == 0:
        return 0.0, 0, detected
    
    # Calculate entropy: length * log2(space_size)
    entropy = len(password) * math.log2(space_size)
    
    return entropy, space_size, detected


def entropy_shannon(password: str) -> float:
    """
    Compute the Shannon-based adjusted entropy for a password. It is a
    measurement of how much of the theoretical per-symbol entropy is actually
    realized by the particular symbols used in the password.

    Returns: scaled_entropy = n * H_shannon where H_shannon = -sum(p_i * log2 p_i)
    and p_i are empirical symbol frequencies observed in the password.
    """
    n = len(password)
    if n == 0:
        return 0.0

    symbol_counts = {}
    for symbol in password:
        symbol_counts[symbol] = symbol_counts.get(symbol, 0) + 1

    H = 0.0
    for count in symbol_counts.values():
        prob = count / n
        if prob > 0.0:
            H -= prob * math.log2(prob)

    return n * H


def entropy_renyi2(password: str) -> float:
    """
    Compute the Rényi-2 (collision) based adjusted entropy for a password.
    This is a conservative estimate that emphasizes symbol collisions and will
    be less than or equal to the Shannon-based entropy. It is particularly 
    sensitive to repeated symbols.

    Returns: scaled_entropy = n * H2 where H2 = -log2(sum p_i^2)
    and p_i are empirical symbol frequencies observed in the password.
    """
    n = len(password)
    if n == 0:
        return 0.0

    symbol_counts = {}
    for symbol in password:
        symbol_counts[symbol] = symbol_counts.get(symbol, 0) + 1

    collision = sum((c / n) ** 2 for c in symbol_counts.values())
    if collision <= 0:
        return 0.0

    H2 = -math.log2(collision)
    return n * H2


def qualitative_strength(entropy_bits: float) -> str:
    """
    Provide a qualitative interpretation of password strength based on entropy.
    
    Returns:
        str: Strength assessment
    """
    if entropy_bits < 28:
        return "Terrible - reconsider your life choices"
    elif entropy_bits < 45:
        return "Weak - crackable in seconds w/dedicated GPU"
    elif entropy_bits < 60:
        return "Moderate - vulnerable to large-scale automation"
    elif entropy_bits < 80:
        return "Good - significant time and resources to crack"
    elif entropy_bits < 128:
        return "Strong - resistant for the foreseeable future"
    else:
        return "Excellent - mathematically infeasible to crack"


def main():
    title = "Password Entropy Calculator"
    print(title + "\n" + "=" * len(title) + "\n")
    print("This tool estimates the entropy of your password based on")
    print("the character space used (standard US QWERTY keyboard only).")
    print()
    
    # Prompt for password without echoing
    password = getpass.getpass("Enter password (input hidden): ")
    
    if not password:
        print("\nNo password entered.")
        return
    
    # Calculate maximum and scaled entropy estimate
    ent_max, space_size, detected = entropy_theoretical(password)
    ent_shannon = entropy_shannon(password)
    ent_renyi2 = entropy_renyi2(password)
    
    # Display results
    print()
    title = "ANALYSIS RESULTS"
    print(title + "\n" + "=" * len(title) + "\n")
    print(f"Password length: {len(password)} characters")
    print(f"Character sets detected:")
    
    symbol_sets = get_symbol_sets()
    
    # Display character set information
    if detected.get('hexadecimal_lower'):
        print("  ✓ Hexadecimal (lowercase): 16 chars")
    elif detected.get('hexadecimal_upper'):
        print("  ✓ Hexadecimal (uppercase): 16 chars")
    else:
        print("  ✗ Hexadecimal (lowercase): 16 chars")
        print("  ✗ Hexadecimal (uppercase): 16 chars")
    
    for set_name in ['lowercase', 'uppercase', 'digits', 'special']:
        is_used = detected.get(set_name, False)
        status = "✓" if is_used else "✗"
        set_size = len(symbol_sets[set_name])
        print(f"  {status} {set_name.capitalize()}: {set_size} chars")
    
    print()
    print(f"Total character space size: {space_size}")
    print(f"Theoretical entropy: {ent_max:0.2f} bits")
    print(f"Shannon-based adjusted entropy: {ent_shannon:0.2f} bits")
    print(f"Rényi2-based  adjusted entropy: {ent_renyi2:0.2f} bits")
    print()
    print(f"Strength assessment (Shannon): {qualitative_strength(ent_shannon)}")
    print(f"Strength assessment (Rényi 2): {qualitative_strength(ent_renyi2)}")
    # Additional information
    print()
    print("Note: This is an estimate based on character space, length, and the per-symbol")
    print("entropy. Actual entropy may be lower if the password contains patterns, ")
    print("dictionary words, or predictable sequences.")
    

if __name__ == "__main__":
    main()
