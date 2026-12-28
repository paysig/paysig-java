package io.paysig;
import java.net.URI;
import java.net.http.*;
import java.time.Duration;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Server-side merchant API client. Never embed project secrets in Android or browser apps. */
public final class PaySig {
 private final String key,secret;
 private final HttpClient http=HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).connectTimeout(Duration.ofSeconds(10)).build();
 public PaySig(String key,String secret){if(key==null||!key.matches("ps_pk_[a-f0-9]{48}")||secret==null||secret.length()<16)throw new IllegalArgumentException("Configure project credentials");this.key=key;this.secret=secret;}
 public static String sign(String secret,String timestamp,String nonce,String method,String path,String rawBody,String idempotency)throws Exception{
  String hash=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(rawBody.getBytes(StandardCharsets.UTF_8)));
  Mac mac=Mac.getInstance("HmacSHA256");mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8),"HmacSHA256"));
  return HexFormat.of().formatHex(mac.doFinal(String.join("\n",timestamp,nonce,method,path,hash,idempotency).getBytes(StandardCharsets.UTF_8)));
 }
 public String request(String method,String path,String rawBody,String idempotency)throws Exception{
  if(!method.matches("GET|POST")||!path.matches("/api/v2/(checkouts|invoices)(/[a-fA-F0-9-]{36})?")||rawBody.getBytes(StandardCharsets.UTF_8).length>32768)throw new IllegalArgumentException("Invalid API request");
  if(method.equals("GET")&&(!rawBody.isEmpty()||!idempotency.isEmpty()))throw new IllegalArgumentException("GET must have an empty body and key");
  if(method.equals("POST")&&!idempotency.matches("[!-~]{1,100}"))throw new IllegalArgumentException("Save a stable idempotency key");
  byte[] bytes=new byte[16];new SecureRandom().nextBytes(bytes);String nonce=HexFormat.of().formatHex(bytes),ts=Long.toString(System.currentTimeMillis()/1000);
  HttpRequest.Builder b=HttpRequest.newBuilder(URI.create("https://paysig.io"+path)).timeout(Duration.ofSeconds(25)).header("Content-Type","application/json").header("PaySig-Key",key).header("PaySig-Timestamp",ts).header("PaySig-Nonce",nonce).header("PaySig-Signature",sign(secret,ts,nonce,method,path,rawBody,idempotency));
  if(method.equals("POST"))b.header("Idempotency-Key",idempotency).POST(HttpRequest.BodyPublishers.ofString(rawBody,StandardCharsets.UTF_8));else b.GET();
  var response=http.send(b.build(),HttpResponse.BodyHandlers.ofInputStream());
  try(var stream=response.body()){byte[] body=stream.readNBytes(262145);if(body.length>262144)throw new IllegalStateException("Response too large");if(response.statusCode()<200||response.statusCode()>=300)throw new IllegalStateException("PaySig HTTP "+response.statusCode());return new String(body,StandardCharsets.UTF_8);}
 }
 public String createCheckout(String amountUsd,String reference,String idempotency)throws Exception{return request("POST","/api/v2/checkouts","{\"amount_usd\":"+quote(amountUsd)+",\"order_reference\":"+quote(reference)+"}",idempotency);}
 public String getCheckout(String id)throws Exception{return request("GET","/api/v2/checkouts/"+uuid(id),"","");}
 public String listInvoices()throws Exception{return request("GET","/api/v2/invoices","","");}
 public String getInvoice(String id)throws Exception{return request("GET","/api/v2/invoices/"+uuid(id),"","");}
 public String createInvoice(String assetId,String amount,String key)throws Exception{return request("POST","/api/v2/invoices","{\"assetId\":"+quote(assetId)+",\"amount\":"+quote(amount)+"}",key);}
 private static String uuid(String id){if(!id.matches("[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}"))throw new IllegalArgumentException("Invalid ID");return id;}
 private static String quote(String value){StringBuilder b=new StringBuilder("\"");for(char c:value.toCharArray()){if(c=='"'||c=='\\')b.append('\\').append(c);else if(c<32)b.append(String.format("\\u%04x",(int)c));else b.append(c);}return b.append('"').toString();}
}
