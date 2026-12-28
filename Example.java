import io.paysig.PaySig;
public class Example {
 public static void main(String[] args) throws Exception {
  var client = new PaySig(System.getenv("PAYSIG_API_KEY"), System.getenv("PAYSIG_API_SECRET"));
  String checkout = client.createCheckout("25.00", "ORDER-1001", "checkout-ORDER-1001");
  System.out.println(checkout); // Save the returned id and checkout_url in your order database.
 }
}
