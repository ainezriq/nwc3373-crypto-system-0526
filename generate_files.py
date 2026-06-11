sizes = {
    "test_1kb.txt": 1024,
    "test_100kb.txt": 102400,
    "test_1mb.txt": 1048576
}

for filename, size in sizes.items():

    with open(filename, "w") as f:
        f.write("A" * size)

print("Files created successfully")