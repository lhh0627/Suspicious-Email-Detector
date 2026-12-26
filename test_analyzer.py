from analyzer import analyze

phish = "URGENT: your account is suspended. Verify your password at http://paypa1.example.com/login."
safe = "Hi, the class notes are at https://example.com/notes. See you Monday."

assert analyze(phish)[1] == "High risk"
assert analyze(safe)[1] == "Low risk"
print("All tests passed")
