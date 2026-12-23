package shop;

import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.impl.client.HttpClients;

/** The import above is left over. Names are checked here. */
class Client {
    Object open() {
        return HttpClients.custom().build();
    }
}
