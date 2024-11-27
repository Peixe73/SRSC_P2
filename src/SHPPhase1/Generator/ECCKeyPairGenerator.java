package SHPPhase1.Generator;

import java.security.*;
import java.security.spec.ECGenParameterSpec;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

public class ECCKeyPairGenerator {
    public static void main(String[] args) throws Exception {
		Security.addProvider(new BouncyCastleProvider());
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC", "BC");
	// What curves for ECC use ? Discussion ...
	// What are good (secure) or bad (not secure) Eliptic curves ?
	// Ongoing research: ex., https://safecurves.cr.yp.to
	
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp384r1");
	//ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp256r1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp192r1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect571k1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect283k1");
	ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp256k1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect233k1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect409r1");
        // Other Curves n different cryptoproviders ...:
	// Curve25519, P384, Curve41417, Curve448-Goldilicks, M-511, P521

	// About ECC Keysizes:
	// Depending from the underlaying used Curves, we can have
	// different key sizes when generating the key pair
	// In most secure applications (including OpenSSL, OpenSSH, Bitcoin)
	// the default key length for the ECC keys is 256 bits (a size
	// considred with equivalence securitt for RSA 3072 bits at least
	// But many different ECC key sizes are possible:
	// 192-bit (secp192r1),
	// 233-bit (sect233k1),
	// 224-bit (secp224k1),
	// 256-bit (secp256k1 and Curve25519),
	// 283-bit (sect283k1),
	// 384-bit (p384 and secp384r1),
	// 409-bit (sect409r1),
	// 414-bit (Curve41417),
	// 448-bit (Curve448-Goldilocks),
	// 511-bit (M-511),
	// 521-bit (P-521),
	// 571-bit (sect571k1)
	// and many others (in ongoing research)
	
	kpg.initialize(ecSpec, new SecureRandom());
	KeyPair ecKeyPair = kpg.generateKeyPair();
	
	PublicKey pubK = ecKeyPair.getPublic();
	String pubKS = Utils1.toHex(pubK.getEncoded());
	PrivateKey pubP = ecKeyPair.getPrivate();
	String pubPS = Utils1.toHex(pubP.getEncoded());
	System.out.println("ECC Public key: " + pubKS);
	System.out.println("ECC Private key: " + pubPS);
    }
}