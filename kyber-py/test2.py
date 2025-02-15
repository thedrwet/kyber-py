from kyber_py.ml_kem import ML_KEM_512

def main():
    try:
        ek, dk = ML_KEM_512.keygen()
    except Exception as e:
        print(f"Error during key generation: {e}")
        return

    try:
        key, ct = ML_KEM_512.encaps(ek)
    except Exception as e:
        print(f"Error during encapsulation: {e}")
        return

    try:
        _key = ML_KEM_512.decaps(dk, ct)
    except Exception as e:
        print(f"Error during decapsulation: {e}")
        return

    assert key == _key
    print("Test passed")

if __name__ == "__main__":
    main()
