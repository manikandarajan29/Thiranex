import re
import hashlib

# Optional: simulate a database of old password hashes
old_password_hashes = set()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def check_password_strength(password):
    score = 0
    feedback = []

    # Length check
    if len(password) >= 12:
        score += 2
    else:
        feedback.append("Password should be at least 12 characters long.")

    # Complexity check
    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters for strength.")
    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters for strength.")
    if re.search(r"[0-9]", password):
        score += 1
    else:
        feedback.append("Include numbers for better security.")
    if re.search(r"[@$!%*?&]", password):
        score += 1
    else:
        feedback.append("Use special characters like @$!%*?&.")

    # Uniqueness check
    if len(set(password)) > len(password) * 0.7:
        score += 1
    else:
        feedback.append("Avoid repeating characters.")

    # Database reuse check
    hashed = hash_password(password)
    if hashed in old_password_hashes:
        feedback.append("This password has been used before. Choose a new one.")
    else:
        old_password_hashes.add(hashed)

    # Strength evaluation
    if score >= 6:
        strength = "Strong"
    elif score >= 4:
        strength = "Moderate"
    else:
        strength = "Weak"

    return strength, feedback


# Interactive usage
password = input("Enter a password to analyze: ")
strength, feedback = check_password_strength(password)
print("Strength:", strength)
print("Feedback:", feedback)

