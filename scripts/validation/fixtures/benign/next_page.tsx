import { GetServerSideProps } from 'next';
import Head from 'next/head';

interface HomeProps {
  posts: { id: number; title: string; excerpt: string }[];
}

export const getServerSideProps: GetServerSideProps<HomeProps> = async () => {
  const res = await fetch('https://jsonplaceholder.typicode.com/posts?_limit=10');
  const posts = await res.json();
  return { props: { posts } };
};

export default function Home({ posts }: HomeProps) {
  return (
    <>
      <Head>
        <title>My Blog</title>
        <meta name="description" content="A simple blog" />
      </Head>
      <main>
        <h1>Latest Posts</h1>
        <ul>
          {posts.map(post => (
            <li key={post.id}>
              <h2>{post.title}</h2>
              <p>{post.excerpt}</p>
            </li>
          ))}
        </ul>
      </main>
    </>
  );
}
