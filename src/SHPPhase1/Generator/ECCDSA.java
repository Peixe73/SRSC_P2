package SHPPhase1.Generator;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;

/**
 * Geracao e verificacao de assinaturas digitais
 * com ECC DSA
 */
public class ECCDSA
{
    public static void main(
        String[]    args)
        throws Exception
    {

        byte[] message = "important msg to sign with ECC/DSA".getBytes();
	KeyPairGenerator kpg = KeyPairGenerator.getInstance("ECDSA", "BC");
	
	//        KeyPairGenerator kpg = KeyPairGenerator.getInstance("ECDSA", "BC");

	// What curves for ECC use ? Discussion ...
	// Have several ... ex., secp256k1 used currently in Bitcoin...                // What are good (secure) or bad (not secure) Eliptic curves ?                 // Ongoing research: ex., https://safecurves.cr.yp.to                   

	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp384r1");
        // ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp256r1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp192r1");
        // ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect571k1");
        // ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect283k1");
	
        ECGenParameterSpec ecSpec= new ECGenParameterSpec("secp256k1");
        // ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect233k1");
        // ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect409r1");
	// ECGenParameterSpec ecSpec = new ECGenParameterSpec("secp256r1");
	// ECGenParameterSpec ecSpec= new ECGenParameterSpec("sect409r1");
	
        // Other Curves n different cryptoproviders ...:
	// Curve25519, P384, Curve41417, Curve448-Goldilicks, M-511, P521

	kpg.initialize(ecSpec, new SecureRandom()); // why ?

        // Gerar par de chaves ECC na curva parameterizada
        KeyPair keyPair= kpg.generateKeyPair();

	//Signature signature = Signature.getInstance("SHA512withECDSA", "BC");
	Signature signature = Signature.getInstance("SHA256withECDSA", "BC");
	//Signature signature = Signature.getInstance("SHA224/ECDSA", "BC");
	signature.initSign(keyPair.getPrivate(), new SecureRandom());
        signature.update(message);

        byte[]  sigBytes = signature.sign();
        System.out.println("ECDSA signature bytes: " + Utils3.toHex(sigBytes));
        System.out.println("Size of Signature    : " + sigBytes.length);

        // Verificar - neste caso estamos a obter a chave publica do par mas
	// em geral usamos a chave publica que previamente conhecemos de
	// quem assinou.
	// 
        signature.initVerify(keyPair.getPublic());
        signature.update(message);

        if (signature.verify(sigBytes))
        {
            System.out.println("Assinatura ECDSA validada - reconhecida");
        }
        else
        {
            System.out.println("Assinatura nao reconhecida");
        }
    }
}
