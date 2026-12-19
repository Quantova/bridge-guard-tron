import org.bouncycastle.pqc.crypto.slhdsa.*;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import java.nio.file.*;
import java.security.SecureRandom;

public class BCTool {
  static SLHDSAParameters P(String v){ return v.equals("128f")?SLHDSAParameters.sha2_128f:SLHDSAParameters.sha2_128s; }

  public static void main(String[] a) throws Exception {
    String cmd=a[0];
    if (cmd.equals("keygen")) {                       // keygen <variant> <dir>
      SLHDSAKeyPairGenerator g=new SLHDSAKeyPairGenerator();
      g.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), P(a[1])));
      AsymmetricCipherKeyPair kp=g.generateKeyPair();
      Files.write(Paths.get(a[2],"pk.raw"), ((SLHDSAPublicKeyParameters)kp.getPublic()).getEncoded());
      Files.write(Paths.get(a[2],"sk.raw"), ((SLHDSAPrivateKeyParameters)kp.getPrivate()).getEncoded());
    } else if (cmd.equals("sign")) {                  // sign <variant> <sk> <msg> <outsig>
      SLHDSAPrivateKeyParameters sk=new SLHDSAPrivateKeyParameters(P(a[1]), Files.readAllBytes(Paths.get(a[2])));
      SLHDSASigner s=new SLHDSASigner(); s.init(true, sk);
      Files.write(Paths.get(a[4]), s.generateSignature(Files.readAllBytes(Paths.get(a[3]))));
    } else if (cmd.equals("verify")) {                // verify <variant> <pk> <msg> <sig>
      SLHDSAPublicKeyParameters pk=new SLHDSAPublicKeyParameters(P(a[1]), Files.readAllBytes(Paths.get(a[2])));
      SLHDSASigner s=new SLHDSASigner(); s.init(false, pk);
      System.out.println(s.verifySignature(Files.readAllBytes(Paths.get(a[3])), Files.readAllBytes(Paths.get(a[4])))?"VALID":"INVALID");
    } else if (cmd.equals("bench")) {                 // bench <variant> <iters>
      String v=a[1]; int it=Integer.parseInt(a[2]);
      byte[] msg=new byte[32]; new SecureRandom().nextBytes(msg);
      SLHDSAKeyPairGenerator g=new SLHDSAKeyPairGenerator();
      g.init(new SLHDSAKeyGenerationParameters(new SecureRandom(), P(v)));
      long t0=System.nanoTime(); AsymmetricCipherKeyPair kp=null;
      for(int i=0;i<it;i++) kp=g.generateKeyPair();
      long tk=System.nanoTime()-t0;
      SLHDSAPrivateKeyParameters sk=(SLHDSAPrivateKeyParameters)kp.getPrivate();
      SLHDSAPublicKeyParameters pk=(SLHDSAPublicKeyParameters)kp.getPublic();
      SLHDSASigner ss=new SLHDSASigner(); ss.init(true,sk);
      byte[] sig=null; long t1=System.nanoTime();
      for(int i=0;i<it;i++){ ss=new SLHDSASigner(); ss.init(true,sk); sig=ss.generateSignature(msg);} 
      long tsg=System.nanoTime()-t1;
      SLHDSASigner sv=new SLHDSASigner(); sv.init(false,pk);
      long t2=System.nanoTime(); boolean ok=true;
      for(int i=0;i<it;i++){ sv=new SLHDSASigner(); sv.init(false,pk); ok&=sv.verifySignature(msg,sig);} 
      long tvf=System.nanoTime()-t2;
      System.out.printf("{\"variant\":\"%s\",\"iters\":%d,\"pk\":%d,\"sig\":%d,\"keygen_ms\":%.3f,\"sign_ms\":%.3f,\"verify_ms\":%.3f,\"ok\":%b}%n",
        v, it, pk.getEncoded().length, sig.length, tk/1e6/it, tsg/1e6/it, tvf/1e6/it, ok);
    }
  }
}
