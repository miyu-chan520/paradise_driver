
/* =====================================================================
 * UDP capture — netfilter LOCAL_IN, filtered by socket UID then by port
 * ===================================================================== */
struct udp_state {
	struct nf_hook_ops nfho;
	spinlock_t lock;
	bool registered;
	bool running;
	bool exact;
	s32 pid;
	u32 uid;
	u16 min_payload;
	u16 max_payload;
	u16 dst_port;
	u64 generation;
	u64 captured;
	u64 overflow;
	u64 cutover_ns;
	struct w_udp_packet *ring;
	u32 capacity;
	u32 head;
	u32 tail;
	u32 count;
	u64 seq;
};

static unsigned int udp_hook(void *priv, struct sk_buff *skb,
			     const struct nf_hook_state *state)
{
	struct udp_state *st = priv;
	struct w_udp_packet *pkt;
	struct udphdr uhbuf;
	struct udphdr *uh;
	struct iphdr *iph;
	struct sock *sk;
	unsigned long flags;
	u32 ihl, len, off, copy, tot;
	u32 sock_uid;

	(void)state;
	if (!st || !st->running)
		return NF_ACCEPT;
	if (!skb || skb->protocol != htons(ETH_P_IP))
		return NF_ACCEPT;
	iph = ip_hdr(skb);
	if (!iph || iph->protocol != IPPROTO_UDP)
		return NF_ACCEPT;

	/* LOCAL_IN runs before ip_local_deliver_finish(), so skb->transport_header
	 * is not positioned yet: the UDP header is at network_header + ihl*4. */
	ihl = iph->ihl * 4;
	if (ihl < sizeof(*iph))
		return NF_ACCEPT;
	off = skb_network_offset(skb) + ihl;
	uh = skb_header_pointer(skb, off, sizeof(uhbuf), &uhbuf);
	if (!uh)
		return NF_ACCEPT;
	if (st->exact && ntohs(uh->dest) != st->dst_port)
		return NF_ACCEPT;

	sk = skb->sk;
	sock_uid = sk ? __kuid_val(sk->sk_uid) : 0;
	if (st->uid && sk && sock_uid != st->uid)
		return NF_ACCEPT;

	/* payload length is bounded by the IP total length and by what the skb
	 * actually carries (a truncated skb must not read past its end) */
	tot = ntohs(iph->tot_len);
	if (tot <= ihl + sizeof(*uh))
		return NF_ACCEPT;
	len = tot - ihl - sizeof(*uh);
	off += sizeof(*uh);
	if (off >= skb->len)
		return NF_ACCEPT;
	if (len > skb->len - off)
		len = skb->len - off;
	if (len < st->min_payload)
		return NF_ACCEPT;

	spin_lock_irqsave(&st->lock, flags);
	if (!st->running || !st->ring || !st->capacity) {
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	if (st->count >= st->capacity) {
		st->overflow++;
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	pkt = &st->ring[st->head];
	memset(pkt, 0, sizeof(*pkt));
	pkt->seq = ++st->seq;
	pkt->ts_ns = ktime_get_ns();
	pkt->src_ip = iph->saddr;
	pkt->dst_ip = iph->daddr;
	pkt->src_port = ntohs(uh->source);
	pkt->dst_port = ntohs(uh->dest);
	pkt->sock_uid = sock_uid;
	copy = len > st->max_payload ? st->max_payload : len;
	if (copy > UDP_PAYLOAD_MAX)
		copy = UDP_PAYLOAD_MAX;
	if (len > copy)
		pkt->flags |= 1;        /* PARADISE_UDP_F_TRUNC */

	if (skb_copy_bits(skb, off, pkt->payload, copy)) {
		spin_unlock_irqrestore(&st->lock, flags);
		return NF_ACCEPT;
	}
	pkt->payload_len = copy;
	st->captured++;
	st->head = (st->head + 1) % st->capacity;
	st->count++;
	spin_unlock_irqrestore(&st->lock, flags);
	return NF_ACCEPT;
}

static int udp_init(struct paradise_priv *priv, struct w_udp_init *r)
{
	struct udp_state *st = priv->udp;
	struct task_struct *t;
	const struct cred *cred;
	unsigned long flags;
	u16 mn = r->min_payload ? r->min_payload : 16;
	u16 mx = r->max_payload ? r->max_payload : UDP_PAYLOAD_MAX;

	if (!st)
		return -EINVAL;
	if (mn > mx || mx > UDP_PAYLOAD_MAX)
		return -EINVAL;
	t = pid_to_task(r->pid);
	if (!t)
		return -ESRCH;
	rcu_read_lock();
	cred = __task_cred(t);
	st->uid = cred ? __kuid_val(cred->uid) : 0;
	rcu_read_unlock();
	put_task_struct(t);

	if (!st->ring) {
		struct w_udp_packet *ring;

		ring = vzalloc(sizeof(struct w_udp_packet) * UDP_PKTCAP);
		if (!ring)
			return -ENOMEM;
		spin_lock_irqsave(&st->lock, flags);
		st->ring = ring;
		st->capacity = UDP_PKTCAP;
		spin_unlock_irqrestore(&st->lock, flags);
	}
	/* the lock is initialised once in priv_init; re-initialising it here
	 * while a previously registered hook may be running would drop an
	 * in-flight owner and corrupt the ring */
	spin_lock_irqsave(&st->lock, flags);
	st->pid = r->pid;
	st->min_payload = mn;
	st->max_payload = mx;
	st->running = true;
	st->exact = false;
	st->dst_port = 0;
	st->generation++;
	st->captured = st->overflow = st->seq = 0;
	st->head = st->tail = st->count = 0;
	st->cutover_ns = ktime_get_ns();
	spin_unlock_irqrestore(&st->lock, flags);

	if (!st->registered) {
		memset(&st->nfho, 0, sizeof(st->nfho));
		st->nfho.hook = udp_hook;
		st->nfho.pf = PF_INET;
		st->nfho.hooknum = NF_INET_LOCAL_IN;
		st->nfho.priority = NF_IP_PRI_FIRST;
		st->nfho.priv = st;
		if (nf_register_hook(&st->nfho)) {
			spin_lock_irqsave(&st->lock, flags);
			st->running = false;
			spin_unlock_irqrestore(&st->lock, flags);
			return -EINVAL;
		}
		st->registered = true;
	}
	return 0;
}

static int udp_stop(struct paradise_priv *priv)
{
	struct udp_state *st = priv->udp;
	unsigned long flags;

	if (!st)
		return -EINVAL;
	spin_lock_irqsave(&st->lock, flags);
	st->running = false;
	st->exact = false;
	st->dst_port = 0;
	spin_unlock_irqrestore(&st->lock, flags);
	return 0;
}

static void put_files_ref(struct files_struct *files)
{
	if (fn_put_files_struct)
		fn_put_files_struct(files);
	else
		atomic_dec(&files->count);
}

static int udp_bind(struct paradise_priv *priv, struct w_udp_bind *r)
{
	struct udp_state *st = priv->udp;
	struct task_struct *t;
	struct files_struct *files;
	struct file *f;
	struct socket *sock = NULL;
	struct sock *sk;
	void *sock_ops;
	unsigned long flags;
	u16 port;

	if (!st)
		return -EINVAL;
	if (r->version != 1)
		return -EINVAL;
	if (!st->running)
		return -EINVAL;
	if (r->pid <= 0 || r->target_fd < 0) {
		udp_stop(priv);
		return -EINVAL;
	}

	t = pid_to_task(r->pid);
	if (!t) {
		udp_stop(priv);
		return -ESRCH;
	}
	/* 4.9 frees files_struct without an RCU grace period, so the RCU
	 * peek at t->files is a UAF race with exit_files(); take a real
	 * reference under task_lock instead. */
	task_lock(t);
	files = t->files;
	if (files)
		atomic_inc(&files->count);
	task_unlock(t);
	put_task_struct(t);
	if (!files) {
		udp_stop(priv);
		return -EBADF;
	}
	rcu_read_lock();
	f = fcheck_files(files, r->target_fd);
	if (f && !get_file_rcu(f))
		f = NULL;
	rcu_read_unlock();
	put_files_ref(files);
	if (!f) {
		udp_stop(priv);
		return -EBADF;
	}

	sock_ops = ksym(P_SOCKET_FILE_OPS);
	if (sock_ops && f->f_op == (const struct file_operations *)sock_ops)
		sock = f->private_data;
	if (!sock) {
		fput(f);
		udp_stop(priv);
		return -ENOTSOCK;
	}
	/* keep the file (and therefore the socket) alive until the port has
	 * been read: a concurrent close would otherwise free the sock */
	sk = sock->sk;
	if (!sk || sk->sk_family != AF_INET || sk->sk_protocol != IPPROTO_UDP) {
		fput(f);
		udp_stop(priv);
		return -EPROTOTYPE;
	}
	port = ntohs(inet_sk(sk)->inet_sport);
	fput(f);
	if (!port) {
		udp_stop(priv);
		return -EINVAL;
	}

	spin_lock_irqsave(&st->lock, flags);
	if (st->exact && st->dst_port == port) {
		/* rebinding the same socket keeps the queue and generation */
	} else {
		st->head = st->tail = st->count = 0;
		st->captured = st->overflow = st->seq = 0;
		st->dst_port = port;
		st->generation++;
		st->cutover_ns = ktime_get_ns();
		st->exact = true;
	}
	r->out_generation = st->generation;
	r->out_cutover_ns = st->cutover_ns;
	spin_unlock_irqrestore(&st->lock, flags);
	return 0;
}

static int udp_read(struct paradise_priv *priv, struct w_udp_read *r,
		    void __user *u)
{
	struct udp_state *st = priv->udp;
	struct w_udp_packet *buf;
	u32 n = 0, cap;
	unsigned long flags;
	int rc = 0;

	if (!st)
		return -EINVAL;
	if (r->version != 1 || !r->buf || r->max_count < 1 ||
	    r->max_count > UDP_READ_MAX)
		return -EINVAL;
	cap = r->max_count;
	buf = vmalloc(sizeof(*buf) * cap);
	if (!buf)
		return -ENOMEM;

	spin_lock_irqsave(&st->lock, flags);
	while (n < cap && st->count && st->ring && st->capacity) {
		buf[n++] = st->ring[st->tail];
		st->tail = (st->tail + 1) % st->capacity;
		st->count--;
	}
	r->out_count = n;
	r->overflow = st->overflow;
	r->captured = st->captured;
	r->generation = st->generation;
	r->cutover_ns = st->cutover_ns;
	r->out_flags = (st->running ? 1 : 0) | (st->exact ? 2 : 0);
	spin_unlock_irqrestore(&st->lock, flags);

	if (n && copy_to_user((void __user *)r->buf, buf, sizeof(*buf) * n))
		rc = -EFAULT;
	vfree(buf);
	if (!rc && copy_to_user(u, r, sizeof(*r)))
		rc = -EFAULT;
	return rc;
}

/* =====================================================================
 * per-connection state and file operations
 * ===================================================================== */
#define PARADISE_PRIV_MAGIC 0x9a4d3c21

static void priv_free(struct paradise_priv *priv)
{
	int i;

	if (!priv)
		return;
	for (i = 0; i < BPK_NR; i++) {
		if (!priv->bp[i])
			continue;
		bp_remove(priv->bp[i]);
		kfree(priv->bp[i]);
		priv->bp[i] = NULL;
	}
	if (priv->ipi) {
		ipi_stop(priv);
		kfree(priv->ipi);
		priv->ipi = NULL;
	}
	if (priv->udp) {
		priv->udp->running = false;
		if (priv->udp->registered) {
			nf_unregister_hook(&priv->udp->nfho);
			priv->udp->registered = false;
		}
		vfree(priv->udp->ring);
		priv->udp->ring = NULL;
		kfree(priv->udp);
		priv->udp = NULL;
	}
	kfree(priv);
}

static int priv_init(struct paradise_priv *priv)
{
	int i;

	for (i = 0; i < BPK_NR; i++) {
		struct pbp_set *s;

		if (priv->bp[i])
			continue;
		s = kzalloc(sizeof(*s), GFP_KERNEL);
		if (!s)
			return -ENOMEM;
		mutex_init(&s->lock);
		spin_lock_init(&s->coord_lock);
		s->kind = i;
		priv->bp[i] = s;
	}
	if (!priv->ipi) {
		priv->ipi = kzalloc(sizeof(struct ipi_state), GFP_KERNEL);
		if (!priv->ipi)
			return -ENOMEM;
		spin_lock_init(&priv->ipi->lock);
	}
	if (!priv->udp) {
		priv->udp = kzalloc(sizeof(struct udp_state), GFP_KERNEL);
		if (!priv->udp)
			return -ENOMEM;
		spin_lock_init(&priv->udp->lock);
	}
	return 0;
}

static int paradise_anon_open(struct inode *inode, struct file *file)
{
	struct paradise_priv *p;

	(void)inode;
	p = kzalloc(sizeof(*p), GFP_KERNEL);
	if (!p)
		return -ENOMEM;
	p->magic = PARADISE_PRIV_MAGIC;
	if (priv_init(p)) {
		priv_free(p);
		return -ENOMEM;
	}
	file->private_data = p;
	return 0;
}

static int paradise_anon_release(struct inode *inode, struct file *file)
{
	(void)inode;
	priv_free(file->private_data);
	file->private_data = NULL;
	return 0;
}
