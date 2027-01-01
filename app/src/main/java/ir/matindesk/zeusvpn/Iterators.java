package ir.matindesk.zeusvpn;

import java.util.Iterator;
import java.util.List;

import io.nekohasekai.libbox.NetworkInterface;
import io.nekohasekai.libbox.NetworkInterfaceIterator;
import io.nekohasekai.libbox.StringIterator;

/** Java implementations of the libbox (gomobile) iterator interfaces. */
final class Iterators {
    private Iterators() {}

    static final class Strings implements StringIterator {
        private final Iterator<String> it;
        private final int size;

        Strings(List<String> values) {
            this.it = values.iterator();
            this.size = values.size();
        }

        @Override public int len() { return size; }
        @Override public boolean hasNext() { return it.hasNext(); }
        @Override public String next() { return it.next(); }
    }

    static final class Interfaces implements NetworkInterfaceIterator {
        private final Iterator<NetworkInterface> it;

        Interfaces(List<NetworkInterface> values) {
            this.it = values.iterator();
        }

        @Override public boolean hasNext() { return it.hasNext(); }
        @Override public NetworkInterface next() { return it.next(); }
    }
}
