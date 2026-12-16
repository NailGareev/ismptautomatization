import java.io.FileInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertStore;
import java.security.cert.CollectionCertStoreParameters;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.Scanner;
import kz.gov.pki.kalkan.jce.provider.KalkanProvider;
import kz.gov.pki.kalkan.jce.provider.cms.CMSProcessableByteArray;
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedData;
import kz.gov.pki.kalkan.jce.provider.cms.CMSSignedDataGenerator;
import kz.gov.pki.kalkan.jce.provider.cms.SignerInformation;

public final class IsMptCms {
    public static void main(String[] args) {
        try {
            serve();
        } catch (Exception | LinkageError error) {
            System.out.println("ERROR SIGNER");
        }
    }

    private static void serve() throws Exception {
        KalkanProvider provider = new KalkanProvider();
        Security.addProvider(provider);
        Base64.Decoder decoder = Base64.getDecoder();
        Scanner input = new Scanner(System.in, StandardCharsets.US_ASCII.name());
        String path = new String(decoder.decode(input.nextLine()), StandardCharsets.UTF_8);
        byte[] passwordBytes = decoder.decode(input.nextLine());
        CharBuffer decodedPassword = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(passwordBytes));
        char[] password = new char[decodedPassword.remaining()];
        decodedPassword.get(password);
        if (decodedPassword.hasArray()) {
            Arrays.fill(decodedPassword.array(), '\0');
        }
        Arrays.fill(passwordBytes, (byte) 0);
        KeyStore store = KeyStore.getInstance("PKCS12", provider);
        PrivateKey key;
        X509Certificate certificate;
        Certificate[] chain;
        try (FileInputStream file = new FileInputStream(path)) {
            store.load(file, password);
            String alias = store.aliases().nextElement();
            key = (PrivateKey) store.getKey(alias, password);
            certificate = (X509Certificate) store.getCertificate(alias);
            chain = store.getCertificateChain(alias);
        } catch (IOException | java.security.UnrecoverableKeyException error) {
            System.out.println("ERROR KEY");
            return;
        } finally {
            Arrays.fill(password, '\0');
        }
        if (key == null || certificate == null || chain == null) {
            System.out.println("ERROR KEY");
            return;
        }
        try {
            certificate.checkValidity();
        } catch (CertificateException error) {
            System.out.println("ERROR VALIDITY");
            return;
        }
        String algorithm = key.getAlgorithm().toUpperCase(Locale.ROOT);
        String digest = CMSSignedDataGenerator.DIGEST_GOST3411_2015_512;
        if (algorithm.contains("RSA")) {
            digest = CMSSignedDataGenerator.DIGEST_SHA256;
        } else if (algorithm.contains("256")) {
            digest = CMSSignedDataGenerator.DIGEST_GOST3411_2015_256;
        }
        CertStore certificates = CertStore.getInstance("Collection",
            new CollectionCertStoreParameters(Arrays.asList(chain)));
        System.out.println("READY");
        while (input.hasNextLine()) {
            String request = input.nextLine();
            boolean attached = request.startsWith("A ");
            byte[] content = decoder.decode(request.substring(2));
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addSigner(key, certificate, digest);
            generator.addCertificatesAndCRLs(certificates);
            CMSSignedData cms = generator.generate(
                new CMSProcessableByteArray(content), attached, provider.getName());
            SignerInformation signer = (SignerInformation) cms.getSignerInfos().getSigners().iterator().next();
            if (!signer.verify(certificate, provider.getName())) {
                throw new SecurityException("CMS verification failed");
            }
            System.out.println(Base64.getEncoder().encodeToString(cms.getEncoded()));
        }
    }
}
